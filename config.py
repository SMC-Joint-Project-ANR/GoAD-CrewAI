"""
config.py -- All agent configuration in one place.

v6.4 changes:
  - MULTI-DAY: OLLAMA_KEEP_ALIVE "60m" -> "24h" (model stays loaded all day)
  - MULTI-DAY: MAX_ITERATIONS 30 -> 150 (complex tasks need many steps)
  - MULTI-DAY: MAX_RETRY_LIMIT 3 -> 5 (more resilient to transient errors)
  - MULTI-DAY: Added KEEPALIVE_PING_INTERVAL for background model pings
  - SHELL: Added PTY_COLS/PTY_ROWS for proper terminal sizing
  - SHELL: Added INTERACTIVE_PROMPT_PATTERNS for prompt detection
  - SHELL: Added INTERACTIVE_PASSWORD_PATTERNS for password prompt detection
  - SHELL: Added SHELL_HEALTH_CHECK_INTERVAL for auto-restart on crash
  - SHELL: SHELL_MAX_OUTPUT_CHARS 6000 -> 8000 (more context for agent)
"""

import os

# ===========================================================================
# LLM SETTINGS
# ===========================================================================
# IMPORTANT: Use 'ollama_chat/' prefix (NOT 'ollama/') for tool calling!
# 'ollama/' -> uses /api/generate (no tool support, no chat format)
# 'ollama_chat/' -> uses /api/chat (supports tools, proper chat format)
#
# Recommended models (in order of preference for agent/tool-calling):
#   1. qwen3:8b                -- Best overall for CrewAI + tool calling
#   2. qwen2.5:14b-instruct    -- Proven working with CrewAI tools
#   3. qwen2.5:7b-instruct     -- Lighter, still good tool compliance
#   4. mistral:7b-instruct     -- Fast, decent ReAct format following
#   5. llama3.1:8b-instruct    -- Good instruction following

OLLAMA_MODEL = "qwen3:8b"
OLLAMA_BASE_URL = "http://localhost:11434"
LLM_TEMPERATURE = 0.2       # low = more deterministic tool format compliance
LLM_TIMEOUT = 3600          # 1 hour -- generous for long-running model inference
LLM_MAX_TOKENS = 4096       # don't restrict too much, model needs room
OLLAMA_NUM_CTX = 16384      # context window -- 16K for qwen3, adjust per model
OLLAMA_REQUEST_TIMEOUT = 3600  # HTTP request timeout (same as LLM_TIMEOUT)
OLLAMA_KEEP_ALIVE = "24h"   # keep model loaded 24 hours -- essential for multi-day runs

# ===========================================================================
# MULTI-DAY AUTONOMOUS SETTINGS
# ===========================================================================
KEEPALIVE_PING_INTERVAL = 1800   # ping model every 30 min to prevent unload
SHELL_HEALTH_CHECK_INTERVAL = 60 # check shell is alive every 60s

# ===========================================================================
# AGENT SETTINGS
# ===========================================================================
MAX_ITERATIONS = 150         # allow up to 150 tool calls per task (multi-day)
MAX_RETRY_LIMIT = 5          # retries on tool errors before giving up
AGENT_VERBOSE = True         # show CrewAI's ReAct reasoning

# ===========================================================================
# RETRY / FALLBACK SETTINGS
# ===========================================================================
# Anti-premature-exit: Agent must use at least this many tool calls before
# we accept a Final Answer. If it tries to quit earlier, the step callback
# injects a "keep going" message via the human message file.
MIN_TOOL_CALLS_BEFORE_FINAL = 5
MAX_SAME_TOOL_FAILURES = 3       # after N consecutive failures with same tool, nudge to switch

# Task-level retry: If the agent's result looks like a failure (too short,
# or contains give-up keywords) AND it used fewer than this many iterations,
# we re-launch the task with enhanced instructions.
TASK_MAX_RETRIES = 3

# Words in the Final Answer that suggest the agent gave up prematurely.
# If these appear AND iteration count is low, trigger auto-retry.
PREMATURE_EXIT_KEYWORDS = [
    "unable to", "could not", "cannot", "failed to",
    "i was unable", "not possible", "no results",
    "i could not", "i cannot", "timed out",
]

# ===========================================================================
# SHELL SETTINGS
# ===========================================================================
SHELL_COMMAND_TIMEOUT = 3600     # 1 hour -- extremely long scans supported
SHELL_MAX_OUTPUT_CHARS = 8000    # slightly more room for large scan output
SHELL_PATH = "/bin/bash"
SHELL_ECHO_DRAIN_WAIT = 0.8     # seconds to wait for PTY echo drain
SHELL_PROGRESS_INTERVAL = 30    # seconds between progress messages

# PTY terminal size -- many tools (smbclient, evil-winrm, msfconsole)
# behave better with a real terminal size set
PTY_COLS = 200
PTY_ROWS = 50

# ===========================================================================
# INTERACTIVE SESSION SETTINGS
# ===========================================================================
# Patterns that indicate the session is waiting for user input (prompt ready).
# Used by collect_output_smart() to stop waiting once a prompt appears.
INTERACTIVE_PROMPT_PATTERNS = [
    r'smb:\s*\\?>',              # smbclient prompt: smb: \>
    r'>\s*$',                    # generic > prompt
    r'\$\s*$',                   # bash $ prompt
    r'#\s*$',                    # root # prompt
    r'PS\s+[A-Z]:\\.*>\s*$',     # PowerShell prompt: PS C:\>
    r'\*Evil-WinRM\*.*>\s*$',    # evil-winrm prompt
    r'mysql>\s*$',               # mysql prompt
    r'ftp>\s*$',                 # ftp prompt
    r'sftp>\s*$',                # sftp prompt
    r'meterpreter\s*>\s*$',      # meterpreter prompt
    r'msf[\d]*\s*[\(>]',        # msfconsole prompt
    r'rpcclient\s*\$>\s*$',     # rpcclient prompt
    r'\(Cmd\)',                  # impacket cmd prompt
    r'C:\\.*>\s*$',              # Windows cmd prompt
    r'\[SSH\].*>\s*$',          # ssh prompt variations
]

# Patterns that indicate the session is asking for a password/credential.
# When detected, the shell will send the input WITHOUT waiting for echo.
INTERACTIVE_PASSWORD_PATTERNS = [
    r'[Pp]assword\s*(?:for\s+\S+\s*)?[:\s]*$',  # Password: / Password for user:
    r'[Pp]assphrase\s*[:\s]*$',                   # Passphrase:
    r'Enter password\s*[:\s]*$',
    r'Password\s*:\s*$',
    r'login:\s*$',                                 # some tools ask "login:"
    r'Enter PEM pass phrase\s*[:\s]*$',
    r'\[sudo\] password for\s+\S+\s*:\s*$',       # sudo password
]

# ===========================================================================
# PATHS
# ===========================================================================
PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(PROJECT_DIR, "logs")
HUMAN_MSG_FILE = os.path.join(PROJECT_DIR, ".human_message")
NOTES_FILE = os.path.join(PROJECT_DIR, "findings.json")

# Ensure log directory exists
os.makedirs(LOG_DIR, exist_ok=True)

# ===========================================================================
# COMMAND SAFETY FILTER
# ===========================================================================
BLOCKED_PATTERNS = [
    r'rm\s+(-[rf]+\s+)?/',
    r'rm\s+(-[rf]+\s+)?\*',
    r'mkfs\.',
    r'dd\s+.*of=/dev/[sh]d',
    r':\(\)\{.*\|.*\}',           # fork bomb
    r'chmod\s+(-R\s+)?777\s+/',
    r'chown\s+(-R\s+)?.*\s+/',
    r'mv\s+/s?bin',
    r'rm\s+(-[rf]+\s+)?/(etc|usr|boot|var)',
    r'shutdown|reboot|init\s+[06]|halt',
]

# ===========================================================================
# MCP SERVER CONFIG (single source of truth -- no separate JSON file)
# ===========================================================================
MCP_SERVERS = {
    "metasploit": {
        "command": "python",
        "args": ["/home/createuser/Desktop/AI/MCP/MetasploitMCP/MetasploitMCP.py",
                 "--transport", "stdio"],
        "description": "Metasploit Framework via RPC",
        "env": {"MSF_HOST": "127.0.0.1", "MSF_PORT": "55553",
                "MSF_USER": "msf", "MSF_PASSWORD": "yourpassword"}
    },
    "hexstrike": {
        "command": "python3",
        "args": ["/home/createuser/Desktop/AI/hexstrike-ai/hexstrike_mcp.py",
                 "--server", "http://localhost:8888"],
        "description": "HexStrike AI v6.0: 150+ security tools, CVE intel, exploit gen",
        "env": {}
    },
    "kali": {
        "command": "python3",
        "args": ["/home/createuser/Desktop/AI/MCP/MCP-Kali-Server/mcp_server.py",
                 "--server", "http://127.0.0.1:5000"],
        "description": "Kali Linux terminal via MCP -- run commands on remote Kali",
        "env": {}
    },
    # Uncomment to enable Atomic Red Team (install first: pip install atomic-red-team-mcp)
    # "atomic-red-team": {
    #     "command": "uvx",
    #     "args": ["atomic-red-team-mcp"],
    #     "description": "MITRE ATT&CK atomic tests -- adversary emulation and TTP execution",
    #     "env": {"ART_EXECUTION_ENABLED": "true"}
    # },
}
