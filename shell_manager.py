"""
shell_manager.py -- Persistent PTY shell for command execution.

v6.4 changes:
  - NEW: Smart prompt detection -- detects when interactive tools are waiting
         for input (smb: \\>, Password:, PS C:\\>, etc.) instead of blind timing
  - NEW: Password prompt detection -- auto-detects "Password:" prompts and
         sends input immediately without waiting for echo (fixes smbclient hang)
  - NEW: PTY terminal sizing -- sets cols/rows so tools like smbclient,
         evil-winrm, msfconsole behave properly
  - NEW: Shell health monitoring -- is_alive() check, auto-restart on crash
  - NEW: collect_output_smart() -- waits for a prompt pattern OR timeout,
         whichever comes first. Much better than pure timer-based collection.
  - NEW: Session state tracking -- knows if we're inside an interactive session
  - FIX: collect_output() no longer exits prematurely after 1s with partial data
  - FIX: interact() properly handles password prompts (smbclient, ssh, etc.)
  - FIX: Better ANSI stripping regex for wider compatibility
"""

import os
import re
import pty
import time
import queue
import fcntl
import struct
import select
import signal
import termios
import subprocess
import threading

from config import (
    SHELL_PATH, SHELL_COMMAND_TIMEOUT, SHELL_MAX_OUTPUT_CHARS,
    BLOCKED_PATTERNS, SHELL_ECHO_DRAIN_WAIT, SHELL_PROGRESS_INTERVAL,
    PTY_COLS, PTY_ROWS,
    INTERACTIVE_PROMPT_PATTERNS, INTERACTIVE_PASSWORD_PATTERNS,
)

# ===========================================================================
# ANSI ESCAPE CODE STRIPPING
# ===========================================================================

_ANSI_RE = re.compile(
    r'\x1b\[[0-9;]*[a-zA-Z]'     # CSI sequences (colors, cursor movement)
    r'|\x1b\][^\x07]*\x07'        # OSC sequences (title bar, hyperlinks)
    r'|\x1b\[?\d*[A-Za-z]'       # other escape sequences
    r'|\x1b[()][AB012]'           # charset selection
    r'|\x1b[>=]'                  # keypad mode
    r'|\r'                         # carriage returns
    r'|\x07'                       # bell
    r'|\x08'                       # backspace
    r'|\x00'                       # null bytes
)


def strip_ansi(text: str) -> str:
    """Remove ANSI escape codes and control characters from text."""
    return _ANSI_RE.sub('', text)


# ===========================================================================
# PROMPT / PASSWORD PATTERN MATCHING
# ===========================================================================

# Compile once at import for speed
_PROMPT_RES = [re.compile(p) for p in INTERACTIVE_PROMPT_PATTERNS]
_PASSWORD_RES = [re.compile(p) for p in INTERACTIVE_PASSWORD_PATTERNS]


def detect_prompt(text: str) -> bool:
    """Check if the text ends with an interactive prompt pattern."""
    # Check last 5 lines (prompt may have blank lines before it)
    lines = text.strip().split('\n')
    check_lines = lines[-5:] if len(lines) > 5 else lines
    for line in check_lines:
        stripped = strip_ansi(line).strip()
        if not stripped:
            continue
        for regex in _PROMPT_RES:
            if regex.search(stripped):
                return True
    return False


def detect_password_prompt(text: str) -> bool:
    """Check if the text ends with a password/credential prompt."""
    lines = text.strip().split('\n')
    check_lines = lines[-3:] if len(lines) > 3 else lines
    for line in check_lines:
        stripped = strip_ansi(line).strip()
        if not stripped:
            continue
        for regex in _PASSWORD_RES:
            if regex.search(stripped):
                return True
    return False


# ===========================================================================
# COMMAND SAFETY FILTER
# ===========================================================================

def is_command_safe(command: str) -> tuple:
    """Check if a command is safe to execute. Returns (safe, reason)."""
    for pattern in BLOCKED_PATTERNS:
        if re.search(pattern, command.strip().lower()):
            return False, f"Blocked: destructive pattern '{pattern}' matched."
    return True, ""


# ===========================================================================
# OUTPUT TRUNCATION
# ===========================================================================

def truncate_output(text: str, max_chars: int = None) -> str:
    """Truncate long output, keeping start and end for context."""
    max_chars = max_chars or SHELL_MAX_OUTPUT_CHARS
    if len(text) <= max_chars:
        return text
    half = max_chars // 2
    return (text[:half]
            + f"\n\n... [TRUNCATED -- {len(text)} chars total, showing first/last {half}] ...\n\n"
            + text[-half:])


# ===========================================================================
# PERSISTENT SHELL
# ===========================================================================

class PersistentShell:
    """
    PTY-based persistent shell that maintains state between commands.
    Directory changes, SSH sessions, env vars, and background processes persist.

    v6.4 features:
      - Smart prompt detection for interactive tools
      - Auto-detect and handle password prompts (smbclient, ssh, etc.)
      - PTY terminal sizing for tool compatibility
      - Health monitoring with auto-restart
      - Session state tracking
    """

    def __init__(self, shell=None):
        self.shell = shell or SHELL_PATH
        self.master_fd = None
        self.slave_fd = None
        self.process = None
        self.output_queue = queue.Queue()
        self.reader_thread = None
        self._lock = threading.Lock()
        # Session state tracking
        self._in_interactive = False
        self._interactive_tool = None
        self._start_count = 0

    # ------------------------------------------------------------------
    # LIFECYCLE
    # ------------------------------------------------------------------

    def start(self):
        """Start or restart the shell process with proper PTY sizing."""
        with self._lock:
            if self.process and self.process.poll() is None:
                return True

            # Clean up old FDs if restarting
            self._cleanup_fds()

            try:
                self.master_fd, self.slave_fd = pty.openpty()

                # Set PTY size -- critical for smbclient, evil-winrm, msfconsole
                # Without this, tools may wrap output weirdly or misbehave
                self._set_pty_size(PTY_COLS, PTY_ROWS)

                self.process = subprocess.Popen(
                    [self.shell],
                    stdin=self.slave_fd, stdout=self.slave_fd, stderr=self.slave_fd,
                    preexec_fn=os.setsid,
                )

                # Start reader thread (or restart if old one died)
                self.reader_thread = threading.Thread(
                    target=self._read_output, daemon=True,
                    name=f"pty-reader-{self._start_count}",
                )
                self.reader_thread.start()
                self._start_count += 1

                time.sleep(0.5)
                self._drain()

                # Set a clean prompt and disable history expansion to avoid
                # issues with special chars in commands
                os.write(self.master_fd, b"export PS1='$ '\n")
                time.sleep(0.3)
                os.write(self.master_fd, b"set +H\n")
                time.sleep(0.2)
                os.write(self.master_fd, b"stty columns 200 rows 50\n")
                time.sleep(0.2)
                self._drain()

                self._in_interactive = False
                self._interactive_tool = None

                return True
            except Exception as e:
                return f"Error: {e}"

    def _set_pty_size(self, cols: int, rows: int):
        """Set PTY terminal size. Prevents line-wrapping issues in tools."""
        if self.master_fd is not None:
            try:
                winsize = struct.pack('HHHH', rows, cols, 0, 0)
                fcntl.ioctl(self.master_fd, termios.TIOCSWINSZ, winsize)
            except Exception:
                pass  # Non-fatal -- some systems don't support this

    def is_alive(self) -> bool:
        """Check if the shell process is still running."""
        if not self.process:
            return False
        return self.process.poll() is None

    def ensure_alive(self):
        """Auto-restart shell if it crashed. Returns True if shell is ready."""
        if self.is_alive():
            return True
        print("  [shell] Process died -- auto-restarting...")
        result = self.start()
        if result is True:
            print(f"  [shell] Restarted (PID {self.process.pid})")
            return True
        print(f"  [shell] Restart failed: {result}")
        return False

    # ------------------------------------------------------------------
    # PTY READER
    # ------------------------------------------------------------------

    def _read_output(self):
        """Background thread: continuously read from PTY into queue."""
        while True:
            try:
                if self.master_fd is None:
                    break
                ready, _, _ = select.select([self.master_fd], [], [], 0.1)
                if ready:
                    data = os.read(self.master_fd, 16384).decode('utf-8', errors='ignore')
                    if data:
                        self.output_queue.put(data)
            except (OSError, ValueError):
                break

    def _drain(self):
        """Drain any stale output from the queue."""
        while not self.output_queue.empty():
            try:
                self.output_queue.get_nowait()
            except queue.Empty:
                break

    # ------------------------------------------------------------------
    # MARKER-BASED EXECUTION (for non-interactive commands)
    # ------------------------------------------------------------------

    def _marker_on_own_line(self, text: str, marker: str) -> bool:
        """
        Check if the marker appears as a standalone line in the output,
        NOT embedded in the echoed command text.
        """
        for line in text.split('\n'):
            stripped = line.strip()
            if 'echo' in stripped and marker in stripped:
                continue
            if '; ' in stripped and marker in stripped:
                continue
            if stripped == marker:
                return True
            if marker in stripped and len(stripped) - len(marker) < 5:
                return True
        return False

    def execute(self, command: str, timeout: float = None, task_logger=None) -> str:
        """
        Execute a command in the persistent shell and wait for completion.
        Uses a unique marker to detect when the command finishes.

        For interactive tools (smbclient, evil-winrm, ssh, etc.), use
        interact() instead -- it handles prompts and passwords properly.
        """
        timeout = timeout or SHELL_COMMAND_TIMEOUT

        # Auto-restart if shell crashed
        if not self.ensure_alive():
            return "Shell error: could not start/restart shell"

        # If we're inside an interactive session, warn the agent
        if self._in_interactive:
            return (
                f"[WARNING] You are inside an interactive {self._interactive_tool or 'session'}. "
                "Use shell_interact to send commands, or shell_interact('exit', wait_seconds=3) "
                "to leave the session first, then use shell_execute."
            )

        # Safety check
        safe, reason = is_command_safe(command)
        if not safe:
            return f"BLOCKED: {reason}"

        try:
            # Drain any leftover output from previous commands
            self._drain()
            time.sleep(0.1)
            self._drain()

            # Create unique completion marker
            marker = f"__DONE_{int(time.time() * 1000)}_{os.getpid()}__"
            full_cmd = f"{command}; echo '{marker}'\n"
            os.write(self.master_fd, full_cmd.encode())

            # Wait for PTY to echo back the command, then drain it
            time.sleep(SHELL_ECHO_DRAIN_WAIT)
            while not self.output_queue.empty():
                try:
                    self.output_queue.get_nowait()
                except queue.Empty:
                    break

            chunks = []
            t0 = time.time()
            found_marker = False
            last_progress = 0

            while time.time() - t0 < timeout:
                try:
                    chunk = self.output_queue.get(timeout=1.0)
                    chunks.append(chunk)

                    # Check marker on own line
                    joined_clean = strip_ansi(''.join(chunks))
                    if self._marker_on_own_line(joined_clean, marker):
                        found_marker = True
                        break

                    # Check if a password prompt appeared during execution.
                    # This can happen with commands like: smbclient //host/share
                    # (without -N flag). Detect and auto-send empty password.
                    if detect_password_prompt(joined_clean):
                        # Send Enter (empty password) to unblock
                        os.write(self.master_fd, b'\n')
                        if task_logger:
                            task_logger.write("[shell] Detected password prompt -- sent Enter (empty)")

                except queue.Empty:
                    # Show progress indicator
                    elapsed = int(time.time() - t0)
                    if elapsed >= 10 and elapsed - last_progress >= SHELL_PROGRESS_INTERVAL:
                        last_progress = elapsed
                        msg = f"  [shell] command running ({elapsed}s)..."
                        print(msg, flush=True)
                        if task_logger:
                            task_logger.write(msg)
                    continue

            elapsed = time.time() - t0

            # Clean up the output
            output = strip_ansi(''.join(chunks))

            # Remove: echoed command, marker, prompt lines
            lines = output.split('\n')
            cleaned = []
            for i, line in enumerate(lines):
                if command in line and 'echo' in line:
                    continue
                if i == 0 and command in line:
                    continue
                if marker in line or line.strip().startswith('__DONE_'):
                    continue
                if f"echo '{marker}'" in line or f'echo "{marker}"' in line:
                    continue
                # Skip bash prompt artifacts
                if re.match(r'^\s*[\u250c\u2514\u2500]*\s*\(.*\).*[\$\#]\s*$', line.strip()):
                    continue
                if re.match(r'^\s*\u2514\u2500\$\s*\u2514\u2500\$\s*$', line.strip()):
                    continue
                # Skip our clean prompt
                if line.strip() == '$':
                    continue
                cleaned.append(line)

            # Trim trailing empty lines
            while cleaned and not cleaned[-1].strip():
                cleaned.pop()

            result = '\n'.join(cleaned).strip()

            if not found_marker:
                suffix = (
                    f"\n\n[COMMAND STILL RUNNING after {int(elapsed)}s -- output above is partial. "
                    "The command continues in background. Run another command or wait.]"
                )
                result = (result + suffix) if result else (
                    f"(command still running after {int(elapsed)}s -- no output captured yet)"
                )

            return truncate_output(result) if result else "(command completed with no output)"

        except Exception as e:
            return f"Error: {e}"

    # ------------------------------------------------------------------
    # SMART OUTPUT COLLECTION (for interactive sessions)
    # ------------------------------------------------------------------

    def collect_output(self, wait_seconds: float = 5.0) -> str:
        """
        Collect output from the PTY queue for up to wait_seconds.

        v6.4 improvement: Uses a minimum wait of 1.5s before allowing
        early exit. Previous version would exit after 0.3s of silence
        when ANY output existed, causing it to miss slow-arriving data
        (e.g., smbclient banner, evil-winrm loading).
        """
        chunks = []
        t0 = time.time()
        min_wait = min(1.5, wait_seconds * 0.3)  # at least 1.5s or 30% of total

        while time.time() - t0 < wait_seconds:
            try:
                chunk = self.output_queue.get(timeout=0.5)
                chunks.append(chunk)
            except queue.Empty:
                elapsed = time.time() - t0
                # Only allow early exit after minimum wait AND having some output
                if chunks and elapsed > min_wait:
                    # Check if we got a prompt (means tool is ready for input)
                    current_text = strip_ansi(''.join(chunks))
                    if detect_prompt(current_text) or detect_password_prompt(current_text):
                        break
                    # If no prompt but silence for >1.5s after getting output, exit
                    if elapsed > min_wait + 1.5:
                        break
                continue

        # Final drain -- grab anything left in buffer
        time.sleep(0.15)
        while not self.output_queue.empty():
            try:
                chunks.append(self.output_queue.get_nowait())
            except queue.Empty:
                break

        text = strip_ansi(''.join(chunks)).strip()
        return text if text else "(no output)"

    # ------------------------------------------------------------------
    # INTERACTIVE SESSION HANDLING
    # ------------------------------------------------------------------

    # Tools that are known to start interactive sessions
    _INTERACTIVE_TOOLS = {
        'evil-winrm', 'smbclient', 'ssh', 'ftp', 'sftp', 'mysql',
        'msfconsole', 'rpcclient', 'impacket-psexec', 'impacket-wmiexec',
        'impacket-smbexec', 'impacket-atexec', 'impacket-dcomexec',
        'netcat', 'nc', 'ncat', 'telnet', 'winrm', 'crackmapexec',
        'psql', 'redis-cli', 'mongo', 'sqlcmd',
    }

    def _detect_interactive_tool(self, input_text: str) -> str:
        """Check if the input is starting a known interactive tool."""
        first_word = input_text.strip().split()[0].split('/')[-1] if input_text.strip() else ''
        if first_word in self._INTERACTIVE_TOOLS:
            return first_word
        # Check for common patterns like "python3 -m impacket..."
        if 'impacket' in input_text.lower():
            return 'impacket'
        return None

    def interact(self, input_text: str, wait_seconds: float = 5.0,
                 task_logger=None) -> str:
        """
        Send input to an interactive session and collect the response.

        v6.4 improvements:
          - Detects password prompts and handles them properly (no echo wait)
          - Tracks interactive session state (knows we're in smbclient, etc.)
          - Uses smart output collection with prompt detection
          - Detects 'exit'/'quit' to clear interactive state
          - Auto-restarts shell if it crashed

        Args:
            input_text: Text to send (a newline is appended automatically)
            wait_seconds: How long to wait for the response (default 5s).
                         Use longer waits (10-15) for starting sessions.
            task_logger: Optional logger for recording interactions.
        """
        # Auto-restart if shell crashed
        if not self.ensure_alive():
            return "Shell error: could not start/restart shell"

        try:
            # Drain any stale output first
            self._drain()
            time.sleep(0.1)
            self._drain()

            # Log what we're sending
            if task_logger:
                task_logger.write_section(f"INTERACT: {input_text}")

            # Check if this starts an interactive tool
            tool = self._detect_interactive_tool(input_text)
            if tool:
                self._in_interactive = True
                self._interactive_tool = tool

            # Check if this exits an interactive session
            if input_text.strip().lower() in ('exit', 'quit', 'logout', 'bye', 'q'):
                self._in_interactive = False
                self._interactive_tool = None

            # Send input (with newline)
            os.write(self.master_fd, (input_text + '\n').encode())

            # Collect response with smart prompt detection
            output = self.collect_output(wait_seconds)

            # Check if the output contains a password prompt
            if detect_password_prompt(output):
                # The tool is asking for a password. The agent likely didn't
                # provide one inline. Return the prompt so the agent knows.
                result = self._clean_interact_output(input_text, output)
                hint = (
                    "\n\n[DETECTED: Password prompt. The tool is asking for credentials. "
                    "Options:\n"
                    "  1. shell_interact('<password>', wait_seconds=5) to type the password\n"
                    "  2. shell_interact('', wait_seconds=3) to send empty/null password\n"
                    "  3. Restart with password inline: e.g., smbclient //host/share -U user%password\n"
                    "  4. For null auth: smbclient //host/share -N]"
                )
                result = result + hint

                if task_logger:
                    task_logger.write_section("INTERACT OUTPUT (password prompt)", result[:2000])
                return result

            # Clean output
            result = self._clean_interact_output(input_text, output)

            # Truncate if huge
            result = truncate_output(result) if result else "(no output -- session may need more time)"

            # If we see the bash prompt after sending 'exit', confirm session ended
            if input_text.strip().lower() in ('exit', 'quit', 'logout'):
                lines = result.split('\n')
                for line in lines[-3:]:
                    s = line.strip()
                    if s == '$' or s.endswith('$') or s.endswith('#'):
                        self._in_interactive = False
                        self._interactive_tool = None
                        result += "\n[Session ended -- back in bash shell]"
                        break

            if task_logger:
                task_logger.write_section("INTERACT OUTPUT", result[:2000])

            return result

        except Exception as e:
            return f"Error: {e}"

    def _clean_interact_output(self, input_text: str, output: str) -> str:
        """Clean interact output: remove echoed input, clean prompt chars."""
        lines = output.split('\n')
        cleaned = []
        input_stripped = input_text.strip()

        for i, line in enumerate(lines):
            stripped = line.strip()
            # Skip echoed command (usually first line)
            if i == 0 and input_stripped and input_stripped in stripped:
                continue
            # Skip our custom prompt marker
            if stripped == '$':
                continue
            cleaned.append(line)

        return '\n'.join(cleaned).strip()

    # ------------------------------------------------------------------
    # RAW INPUT
    # ------------------------------------------------------------------

    def send_input(self, text: str):
        """Send raw input to the shell (with newline)."""
        if self.master_fd is not None:
            os.write(self.master_fd, (text + '\n').encode())

    def send_raw(self, text: str):
        """Send raw bytes to the shell without appending newline."""
        if self.master_fd is not None:
            os.write(self.master_fd, text.encode())

    def send_ctrl_c(self):
        """Send Ctrl+C to cancel the current command."""
        if self.master_fd is not None:
            os.write(self.master_fd, b'\x03')
            time.sleep(0.5)
            self._drain()
            self._in_interactive = False
            self._interactive_tool = None
            return "Sent Ctrl+C to shell (interactive session cleared)"
        return "Shell not running"

    # ------------------------------------------------------------------
    # STATUS & CLEANUP
    # ------------------------------------------------------------------

    def get_status(self):
        """Get shell status string including interactive session info."""
        if not self.process:
            return "Shell not started (will auto-start on first command)"
        if self.process.poll() is not None:
            return f"Shell exited (code {self.process.poll()}) -- will auto-restart on next command"
        status = f"Shell running (PID {self.process.pid})"
        if self._in_interactive:
            status += f" [inside {self._interactive_tool or 'interactive session'}]"
        return status

    def _cleanup_fds(self):
        """Close file descriptors (used before restart)."""
        for fd_name in ('master_fd', 'slave_fd'):
            fd = getattr(self, fd_name, None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, fd_name, None)

    def close(self):
        """Clean up shell process and file descriptors."""
        try:
            if self.process and self.process.poll() is None:
                try:
                    os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass
                self.process.wait(timeout=5)
        except Exception:
            if self.process:
                self.process.kill()
        finally:
            self._cleanup_fds()
            self._in_interactive = False
            self._interactive_tool = None
