# CHANGELOG -- Pentest Agent v6

## v6.5 -- Automatic Fallback Chain (Research > Shell > MCP > Retry)

### Problem: Agent gives up after one failed tool

When shell_execute fails (connection refused, timeout, auth error), a 7B model often
just reports the error as its Final Answer instead of trying alternative tools. The
backstory said "follow the fallback chain" but the model doesn't reliably follow
abstract instructions -- it needs the failure output itself to point to the next step.

### NEW: Smart failure hints in tool output (tools.py)

When a tool returns an error, the output now includes a concrete `[FALLBACK: ...]` hint
that tells the model exactly what to try next. This is the mechanism that makes the
Research > Shell > MCP > Retry chain actually work for small models.

**7 shell failure patterns detected:**
- connection refused → "try different port, web_search, mcp_call hexstrike"
- host unreachable → "verify IP, ping, nmap -Pn"
- command not found → "check spelling, which, use alternative or mcp_call"
- permission denied → "sudo, different creds, web_search privesc"
- timeout → "add timeout flags, faster technique, mcp_call"
- authentication failed → "different creds, null auth, web_search defaults, crackmapexec"
- DNS failure → "use IP directly, check /etc/hosts, dig"

**2 MCP failure patterns detected:**
- not connected → "use shell_execute directly, run autoconnect"
- error/exception → "shell_execute instead, web_search, different MCP server"

**Empty output detection:**
- Commands that return no output get a hint to try different flags, web_search, or mcp_call

### NEW: Same-tool-failure detection in step callback (agent_builder.py)

The step callback now tracks success/failure of recent tool calls. If the agent fails
N times in a row with the same tool (default: 3), it injects a targeted "switch tools"
message via the human message file:

- 3x shell failures → "Try web_search or mcp_call"
- 3x MCP failures → "Try shell_execute or web_search"
- 3x web_search → "Stop searching, try shell_execute or mcp_call"

### NEW: Duplicate command detection (agent_builder.py)

If the agent runs the exact same command 3 times in a row, the callback injects:
"STOP: Same command 3 times. Try DIFFERENT command/tool/approach."

### NEW: Enhanced step status reporting

Every 10 iterations, the callback now shows both tools used AND recent success/failure
counts, so you can see at a glance if the agent is productive or stuck.

### Config (config.py)

| Setting | Value | Purpose |
|---------|-------|---------|
| MAX_SAME_TOOL_FAILURES | 3 | Consecutive same-tool failures before nudge |

### How the full chain works

```
Agent runs shell_execute('nmap target') → connection refused
  tools.py appends: [FALLBACK: Try web_search, mcp_call, different port...]
  Agent sees hint → tries web_search

Agent runs web_search('nmap bypass firewall') → finds techniques
  Agent tries shell_execute('nmap -Pn target') → still fails

3 shell_execute failures in a row detected by step_callback
  Injects: "SWITCH TOOLS. Try mcp_call or web_search"
  Agent tries mcp_call('hexstrike', 'scanTarget', ...)

Agent tries to give Final Answer after 3 steps
  step_callback detects premature exit (MIN_TOOL_CALLS_BEFORE_FINAL=5)
  Injects: "Do NOT give up. Try these untried tools: ..."
```

### Files Changed
- **tools.py**: Added _SHELL_FAILURE_PATTERNS, _MCP_FAILURE_PATTERNS, _append_failure_hint(),
  _check_empty_or_useless(). Wired into shell_execute, shell_interact, mcp_call _run methods.
- **agent_builder.py**: Added _recent_tool_results and _last_commands tracking.
  Enhanced step_callback with same-tool-failure detection, duplicate command detection,
  and richer status reporting.
- **config.py**: Added MAX_SAME_TOOL_FAILURES = 3.

---

## v6.4 -- Interactive Shell Overhaul, Multi-Day Operations

### Core Problem: Agent gets stuck on smbclient password prompts

When the agent runs `smbclient //host/share`, smbclient prompts `Password for [user]:` and
the old shell_interact just... hung. Three root causes:

1. **No prompt detection** -- `collect_output()` used a pure timer with a flawed early-exit
   that stopped after 1.0s of silence. Password prompts arrive fast but the agent didn't know
   the tool was waiting for input vs still processing.

2. **No password awareness** -- The shell had no concept of "this is a password prompt".
   smbclient, ssh, ftp, sudo all ask for passwords differently and the shell treated them
   all as generic output.

3. **Agent didn't know inline credential patterns** -- The model didn't know that
   `smbclient //host/share -U 'user%pass'` or `-N` for null auth would bypass the prompt.

### FIX: Smart prompt & password detection (shell_manager.py)

New prompt detection system with compiled regex patterns:
- `detect_prompt(text)` -- checks if output ends with a known interactive prompt
  (smb:\>, PS C:\>, $, #, meterpreter>, ftp>, mysql>, rpcclient$>, etc.)
- `detect_password_prompt(text)` -- checks for password/credential prompts
  (Password:, Password for user:, Passphrase:, [sudo] password for user:, etc.)
- Patterns configured in `config.py` (INTERACTIVE_PROMPT_PATTERNS, INTERACTIVE_PASSWORD_PATTERNS)

### FIX: Smart output collection (shell_manager.py)

`collect_output()` completely rewritten:
- **Old**: Exits after 0.3s of silence if ANY output exists and time > 1.0s
- **New**: Minimum wait of 1.5s (or 30% of total wait). After that, exits only if:
  - A prompt pattern is detected (tool is ready for input), OR
  - A password prompt is detected, OR
  - Silence for >1.5s after minimum wait
- This fixes the premature exit that caused partial output from smbclient, evil-winrm, etc.

### FIX: Password prompt handling in execute() and interact()

**shell_execute**: Now auto-detects password prompts during command execution. If smbclient
or similar tool asks for a password mid-command, the shell sends Enter (empty password) to
unblock it, preventing the 30-minute timeout hang.

**shell_interact**: When a password prompt is detected in the output, returns a helpful
hint to the agent:
```
[DETECTED: Password prompt. The tool is asking for credentials. Options:
  1. shell_interact('<password>', wait_seconds=5) to type the password
  2. shell_interact('', wait_seconds=3) to send empty/null password
  3. Restart with password inline: e.g., smbclient //host/share -U user%password
  4. For null auth: smbclient //host/share -N]
```

### NEW: Interactive session state tracking

The shell now tracks whether we're inside an interactive session:
- `_in_interactive` flag + `_interactive_tool` name
- When `shell_interact("smbclient ...")` is called, the shell knows we're in smbclient
- When `shell_interact("exit")` is called, the flag clears
- If `shell_execute` is called while inside a session, it warns the agent:
  "You are inside an interactive session. Use shell_interact to send commands,
  or shell_interact('exit') to leave first."
- `send_ctrl_c()` also clears the interactive state
- `get_status()` shows current session info

### NEW: PTY terminal sizing

Added proper PTY size setting (200 cols x 50 rows):
- Uses `fcntl.ioctl(TIOCSWINSZ)` on the master FD
- Also runs `stty columns 200 rows 50` inside the shell
- Fixes tools like smbclient, evil-winrm, msfconsole that wrap output
  weirdly on tiny terminals
- Configurable via PTY_COLS/PTY_ROWS in config.py

### NEW: Shell health monitoring & auto-restart

- `is_alive()` -- check if shell process is running
- `ensure_alive()` -- auto-restart if crashed (called before every execute/interact)
- `_cleanup_fds()` -- properly close old file descriptors before restart
- Shell sets a clean prompt (`PS1='$ '`) and disables history expansion (`set +H`)
  on startup to avoid issues with special characters

### NEW: Backstory credential examples

Agent backstory now includes inline credential patterns for common tools:
```
smbclient //host/share -U 'user%password'
smbclient //host/share -N              (null auth)
evil-winrm -i host -u user -p password
rpcclient -U 'user%password' host
rpcclient -U '' -N host                (null session)
crackmapexec smb host -u user -p pass
impacket-psexec user:password@host
```

---

## v6.4 -- Multi-Day Autonomous Operation

### Problem: Agent only runs for 30 iterations, model unloads after 60 min

For autonomous multi-day pentesting, three things needed to change:
1. The model unloads from GPU after 60 minutes of inactivity (between long scans)
2. MAX_ITERATIONS=30 limits the agent to only 30 tool calls per task
3. No mechanism to detect or recover from shell/model crashes during long runs

### FIX: Extended keep_alive and background ping

- `OLLAMA_KEEP_ALIVE` changed from `"60m"` to `"24h"`
- New background keepalive thread pings the model every 30 minutes
  (configurable via KEEPALIVE_PING_INTERVAL)
- Even under memory pressure, the periodic ping prevents Ollama from unloading
- start_services.sh also updated to use 24h keep_alive during warmup

### FIX: Higher iteration and timeout limits

| Setting | v6.2 | v6.4 | Why |
|---------|------|------|-----|
| MAX_ITERATIONS | 30 | 150 | Complex multi-step tasks need many tool calls |
| MAX_RETRY_LIMIT | 3 | 5 | More resilient to transient errors |
| LLM_TIMEOUT | 1800 | 3600 | 1 hour for very slow inference |
| OLLAMA_REQUEST_TIMEOUT | 1800 | 3600 | Match LLM timeout |
| SHELL_COMMAND_TIMEOUT | 1800 | 3600 | Support extremely long scans |
| SHELL_MAX_OUTPUT_CHARS | 6000 | 8000 | More context for large scan output |
| OLLAMA_KEEP_ALIVE | "60m" | "24h" | Model stays loaded all day |

### FIX: Persistence instructions in backstory

Added explicit "NEVER GIVE UP" section to the agent backstory:
- "You are designed to run for hours or even days. Do not stop early."
- "If one approach fails, try another. If a tool does not work, try a different one."
- "Only provide a Final Answer when you have genuinely exhausted your options."
- Error loop detection threshold raised from 3 to 5 consecutive errors

### FIX: Shell auto-restart

`ensure_alive()` is called before every `execute()` and `interact()` call.
If the shell process died (OOM kill, signal, etc.), it auto-restarts with a new
PTY, fresh prompt, and proper terminal sizing.

---

## Files Changed (v6.2 -> v6.4)

### config.py
- OLLAMA_KEEP_ALIVE: "60m" -> "24h"
- LLM_TIMEOUT: 1800 -> 3600
- OLLAMA_REQUEST_TIMEOUT: 1800 -> 3600
- MAX_ITERATIONS: 30 -> 150
- MAX_RETRY_LIMIT: 3 -> 5
- SHELL_COMMAND_TIMEOUT: 1800 -> 3600
- SHELL_MAX_OUTPUT_CHARS: 6000 -> 8000
- NEW: KEEPALIVE_PING_INTERVAL = 1800
- NEW: SHELL_HEALTH_CHECK_INTERVAL = 60
- NEW: PTY_COLS = 200, PTY_ROWS = 50
- NEW: INTERACTIVE_PROMPT_PATTERNS (14 patterns)
- NEW: INTERACTIVE_PASSWORD_PATTERNS (7 patterns)

### shell_manager.py (MAJOR OVERHAUL)
- NEW: detect_prompt() -- regex-based prompt detection
- NEW: detect_password_prompt() -- password prompt detection
- NEW: _set_pty_size() -- PTY terminal sizing via ioctl
- NEW: is_alive() -- shell health check
- NEW: ensure_alive() -- auto-restart on crash
- NEW: _cleanup_fds() -- proper FD cleanup for restarts
- NEW: _detect_interactive_tool() -- track interactive session state
- NEW: _clean_interact_output() -- better output cleaning
- REWRITE: collect_output() -- smart prompt-aware collection
- REWRITE: interact() -- password detection, session tracking, helpful hints
- UPDATED: execute() -- password prompt auto-handling, session state warning
- UPDATED: start() -- PTY sizing, clean prompt, stty setup
- UPDATED: send_ctrl_c() -- clears interactive state
- UPDATED: get_status() -- shows interactive session info
- UPDATED: _read_output() -- larger buffer (16384 vs 8192)
- UPDATED: ANSI regex -- handles charset selection, keypad mode, backspace, null

### tools.py
- UPDATED: shell_execute description -- smbclient -N tip
- UPDATED: shell_interact description -- password handling examples,
  inline credential patterns for smbclient, evil-winrm, ssh

### agent_builder.py
- NEW: "HANDLING PASSWORDS AND INTERACTIVE PROMPTS" section with 10 examples
- NEW: "PERSISTENCE -- NEVER GIVE UP" section for multi-day operation
- NEW: Tips about exiting interactive sessions before shell_execute
- UPDATED: Agent goal includes "Never give up" language
- UPDATED: Error loop threshold 3 -> 5

### main.py
- NEW: Background keepalive thread (pings model every 30 min)
- NEW: start_keepalive() / stop_keepalive()
- UPDATED: run_task() calls shell.ensure_alive() before starting
- UPDATED: Pre-flight shows max iterations and keepalive interval
- UPDATED: Version banner to v6.4

### start_services.sh
- UPDATED: warmup keep_alive "60m" -> "24h"

### mcp_manager.py -- No changes
### task_logger.py -- No changes
