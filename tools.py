"""
tools.py -- All CrewAI tools for the pentest agent.

v6.4 changes:
  - shell_interact: Better description with smbclient password examples
  - shell_interact: Auto-detects when inside interactive session
  - shell_execute: Warns if called during interactive session
  - All tools: cache bypass preserved, human injection preserved
  - Auto-save: Now also saves interactive session findings
"""

import os
import re
import json
import html as html_mod
import requests
from typing import Type, Optional, Callable
from urllib.parse import quote_plus, unquote
from datetime import datetime

from crewai.tools import BaseTool
from pydantic import BaseModel, Field, ConfigDict

from config import HUMAN_MSG_FILE, NOTES_FILE
from shell_manager import PersistentShell, truncate_output
from mcp_manager import mcp_call as _mcp_call_impl

# ===========================================================================
# SHARED STATE
# ===========================================================================

_shell: PersistentShell = None
_task_logger = None


def set_shell(shell: PersistentShell):
    global _shell
    _shell = shell


def set_task_logger(logger):
    global _task_logger
    _task_logger = logger


# ===========================================================================
# HUMAN MESSAGE INJECTION
# ===========================================================================

def _check_inject_message() -> str:
    """Check for a queued human message and consume it."""
    if os.path.exists(HUMAN_MSG_FILE):
        try:
            with open(HUMAN_MSG_FILE, 'r') as f:
                msg = f.read().strip()
            os.remove(HUMAN_MSG_FILE)
            if msg:
                return f"\n[HUMAN MESSAGE]: {msg}\n"
        except Exception:
            pass
    return ""


# ===========================================================================
# NOTES SYSTEM
# ===========================================================================

def load_notes() -> list:
    """Load notes from disk."""
    if os.path.exists(NOTES_FILE):
        try:
            with open(NOTES_FILE, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, IOError):
            pass
    return []


def _save_notes(notes: list):
    """Write notes to disk."""
    with open(NOTES_FILE, 'w') as f:
        json.dump(notes, f, indent=2)


def get_notes_summary() -> str:
    """Build a summary of saved notes for agent context injection."""
    notes = load_notes()
    if not notes:
        return ""
    lines = ["SAVED FINDINGS (from previous actions):"]
    for n in notes[-30:]:
        cat = n.get('category', 'note')
        text = n.get('text', '')
        lines.append(f"  [{cat.upper()}] {text}")
    return "\n".join(lines)


# ===========================================================================
# AUTO-SAVE RECON RESULTS
# ===========================================================================

_RECON_COMMANDS = [
    'nmap', 'gobuster', 'nikto', 'enum4linux', 'smbclient', 'rpcclient',
    'crackmapexec', 'ldapsearch', 'dig', 'whatweb', 'wpscan', 'feroxbuster',
    'dirb', 'ffuf', 'masscan', 'nbtscan', 'onesixtyone', 'snmpwalk',
]


def _condense_nmap_output(output: str) -> str:
    """Extract just the target, open ports, and OS from nmap output."""
    lines = output.strip().split('\n')
    condensed = []
    for line in lines:
        stripped = line.strip()
        if any(k in stripped.lower() for k in [
            'scan report for', '/tcp', '/udp', 'os details', 'os cpe',
            'mac address', 'service info', 'running:', 'host:', 'domain:',
        ]):
            if '/tcp' in stripped or '/udp' in stripped:
                port_str = stripped.split('/')[0].strip()
                try:
                    port_num = int(port_str)
                    if port_num >= 49000:
                        continue
                except ValueError:
                    pass
            condensed.append(stripped)
    return '\n'.join(condensed) if condensed else output[:500]


def _condense_generic_output(command: str, output: str) -> str:
    """Condense generic tool output to first meaningful lines."""
    lines = [l.strip() for l in output.strip().split('\n') if l.strip()]
    lines = [l for l in lines if not l.startswith(('Starting ', 'Completed ', '==='))]
    return '\n'.join(lines[:20])


def _auto_save_recon(command: str, output: str):
    """Auto-save results from reconnaissance commands to persistent notes."""
    if not output or len(output) < 50:
        return
    if 'error' in output.lower()[:100] or 'blocked' in output.lower()[:100]:
        return

    cmd_base = command.strip().split()[0].split('/')[-1] if command.strip() else ''
    if cmd_base not in _RECON_COMMANDS:
        return

    if cmd_base == 'nmap' or cmd_base == 'masscan':
        condensed = _condense_nmap_output(output)
    else:
        condensed = _condense_generic_output(command, output)

    if not condensed:
        return

    note_text = f"[{cmd_base}] {condensed}"

    notes = load_notes()
    cmd_parts = command.strip().split()
    for existing in notes:
        if existing.get('category') == 'recon_auto' and cmd_base in existing.get('text', ''):
            for part in cmd_parts:
                if re.match(r'\d+\.\d+\.\d+\.\d+', part):
                    if part in existing.get('text', ''):
                        existing['text'] = note_text
                        existing['timestamp'] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                        _save_notes(notes)
                        return

    note = {
        "text": note_text,
        "category": "recon_auto",
        "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    }
    notes.append(note)
    _save_notes(notes)


# ===========================================================================
# FALLBACK HINTS -- Guide the agent to the next tool when something fails
# ===========================================================================

# Error patterns and their suggested fallback actions.
# When tool output matches a pattern, the hint is appended.
# This is what makes the Research > Shell > MCP > Retry chain actually work
# for small models that don't reliably follow abstract backstory instructions.

_SHELL_FAILURE_PATTERNS = [
    # (pattern, hint)
    (r'connection refused',
     "FALLBACK: Connection refused. Try: 1) Different port/service, "
     "2) web_search for alternative access methods, "
     "3) mcp_call('hexstrike', ...) to scan for open services."),

    (r'no route to host|host unreachable|network is unreachable',
     "FALLBACK: Host unreachable. Try: 1) Verify the target IP, "
     "2) shell_execute('ping -c 1 <target>') to check connectivity, "
     "3) shell_execute('nmap -Pn <target>') to skip host discovery."),

    (r'command not found',
     "FALLBACK: Command not found. Try: 1) Check the tool name spelling, "
     "2) shell_execute('which <tool>') or shell_execute('apt list --installed | grep <tool>'), "
     "3) Use an alternative tool or mcp_call for the same task."),

    (r'permission denied|access denied|access is denied',
     "FALLBACK: Permission denied. Try: 1) Run with sudo, "
     "2) Try different credentials, "
     "3) web_search for privilege escalation techniques for this service."),

    (r'timed? ?out|command still running',
     "FALLBACK: Command timed out. Try: 1) Add timeout flags (e.g., nmap --max-retries 1 --host-timeout 60s), "
     "2) Use a faster scan technique, "
     "3) mcp_call to try the operation through an MCP server instead."),

    (r'authentication fail|login fail|logon fail|wrong password|bad password',
     "FALLBACK: Authentication failed. Try: 1) Different credentials or null auth (-N flag), "
     "2) web_search for default credentials for this service, "
     "3) save_note the failed creds and try credential spraying with crackmapexec."),

    (r'name or service not known|could not resolve|dns.*fail',
     "FALLBACK: DNS resolution failed. Try: 1) Use the IP address directly instead of hostname, "
     "2) shell_execute('cat /etc/hosts') to check local DNS, "
     "3) shell_execute('dig <hostname>') to troubleshoot DNS."),
]

_MCP_FAILURE_PATTERNS = [
    (r'not connected|run autoconnect',
     "FALLBACK: MCP server not connected. Try: 1) Use shell_execute to run the command directly, "
     "2) Ask the human to run 'autoconnect' from the menu."),

    (r'error|exception|fail',
     "FALLBACK: MCP call failed. Try: 1) shell_execute to run the same operation directly from CLI, "
     "2) web_search for the tool/technique you need, "
     "3) Try a different MCP server or tool name."),
]


def _append_failure_hint(result: str, patterns: list) -> str:
    """Check if tool output matches known failure patterns, append hint if so."""
    result_lower = result.lower()
    for pattern, hint in patterns:
        if re.search(pattern, result_lower):
            return result + f"\n\n[{hint}]"
    return result


def _check_empty_or_useless(result: str, command: str = "") -> str:
    """If the result is empty or clearly useless, add a nudge to try alternatives."""
    stripped = result.strip()
    if not stripped or stripped == "(command completed with no output)":
        tool_name = command.strip().split()[0].split('/')[-1] if command.strip() else 'the command'
        return (
            result + f"\n\n[HINT: {tool_name} produced no output. This could mean: "
            "the target is down, the service isn't running, or wrong parameters. "
            "Try: 1) Different flags or target, 2) web_search for correct syntax, "
            "3) mcp_call as an alternative approach.]"
        )
    return result


# ===========================================================================
# TOOL 1: shell_execute
# ===========================================================================

class ShellExecuteInput(BaseModel):
    """Input schema for shell_execute."""
    model_config = ConfigDict(title="shell_execute")
    command: str = Field(description="Shell command to run")


class ShellExecuteTool(BaseTool):
    name: str = "shell_execute"
    description: str = (
        "Run a command in your persistent Kali Linux shell and wait for it to complete. "
        "Good for commands that run and finish (scans, file operations, one-shot tools). "
        "For interactive sessions (evil-winrm, smbclient, ssh, etc.), use shell_interact instead. "
        "TIP: For smbclient without password, use -N flag: smbclient //host/share -N"
    )
    args_schema: Type[BaseModel] = ShellExecuteInput
    cache_function: Optional[Callable] = lambda _args, _result: False

    def _run(self, command: str) -> str:
        if _shell is None:
            return "Error: Shell not initialized"
        if _task_logger:
            _task_logger.write_section(f"SHELL: {command}")

        result = _shell.execute(command, task_logger=_task_logger)

        if _task_logger:
            _task_logger.write_section("SHELL OUTPUT", result[:2000])

        # Auto-save recon results to persistent notes
        _auto_save_recon(command, result)

        # Check for failures and append fallback hints
        result = _check_empty_or_useless(result, command)
        result = _append_failure_hint(result, _SHELL_FAILURE_PATTERNS)

        injected = _check_inject_message()
        if injected:
            result = injected + result
            if _task_logger:
                _task_logger.write(f"INJECTED: {injected.strip()}")

        return result


# ===========================================================================
# TOOL 2: shell_interact -- Interactive session support
# ===========================================================================

class ShellInteractInput(BaseModel):
    """Input schema for shell_interact."""
    model_config = ConfigDict(title="shell_interact")
    input: str = Field(description="Text to send to the interactive session")
    wait_seconds: int = Field(
        default=5,
        description="Seconds to wait for response (use 10-15 for starting sessions, 3-5 for commands)"
    )


class ShellInteractTool(BaseTool):
    name: str = "shell_interact"
    description: str = (
        "Send input to an interactive session and read the response. "
        "Use this for tools that give you a prompt: evil-winrm, smbclient, ftp, ssh, "
        "mysql, msfconsole, impacket-psexec, rpcclient, netcat shells, and more. "
        "First call starts the session (use wait_seconds=10-15), then send commands with wait_seconds=3-5. "
        "Send 'exit' when done to return to bash.\n"
        "PASSWORD HANDLING: If the tool asks for a password, send the password as input. "
        "For null/empty passwords, send empty string ''. "
        "Better yet, pass credentials inline to avoid prompts:\n"
        "  smbclient //host/share -U user%password  (or -N for null auth)\n"
        "  evil-winrm -i host -u user -p password\n"
        "  ssh user@host (then send password when prompted)"
    )
    args_schema: Type[BaseModel] = ShellInteractInput
    cache_function: Optional[Callable] = lambda _args, _result: False

    def _run(self, input: str, wait_seconds: int = 5) -> str:
        if _shell is None:
            return "Error: Shell not initialized"

        result = _shell.interact(input, wait_seconds=float(wait_seconds),
                                 task_logger=_task_logger)

        # Check for failures and append fallback hints
        result = _append_failure_hint(result, _SHELL_FAILURE_PATTERNS)

        injected = _check_inject_message()
        if injected:
            result = injected + result
            if _task_logger:
                _task_logger.write(f"INJECTED: {injected.strip()}")

        return result


# ===========================================================================
# TOOL 3: mcp_call
# ===========================================================================

class McpCallInput(BaseModel):
    """Input schema for mcp_call."""
    model_config = ConfigDict(title="mcp_call")
    server_name: str = Field(description="MCP server: metasploit, hexstrike, or kali")
    tool_name: str = Field(description="Tool to call on the server")
    arguments: str = Field(default="{}", description="JSON arguments string")


class McpCallTool(BaseTool):
    name: str = "mcp_call"
    description: str = (
        "Call a tool on a connected MCP server. Available servers: "
        "metasploit (exploits, payloads, sessions), "
        "hexstrike (CVE lookups, exploit generation, security analysis), "
        "kali (run commands on a remote Kali instance). "
        "Use mcp_call whenever an MCP server has the capability you need."
    )
    args_schema: Type[BaseModel] = McpCallInput

    def _run(self, server_name: str, tool_name: str, arguments: str = "{}") -> str:
        if _task_logger:
            _task_logger.write_section(f"MCP: {server_name}/{tool_name}", arguments)
        result = _mcp_call_impl(server_name, tool_name, arguments)
        if _task_logger:
            _task_logger.write_section("MCP OUTPUT", result[:2000])

        # Check for failures and append fallback hints
        result = _append_failure_hint(result, _MCP_FAILURE_PATTERNS)

        return result


# ===========================================================================
# WEB HELPERS
# ===========================================================================

_WEB_HEADERS = {
    'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
}


def _decode_ddg_url(raw_url: str) -> str:
    """Decode DuckDuckGo redirect URLs."""
    if 'duckduckgo.com/l/' in raw_url:
        match = re.search(r'uddg=([^&]+)', raw_url)
        if match:
            return unquote(match.group(1))
    if raw_url.startswith('//'):
        return 'https:' + raw_url
    return raw_url


def _extract_text_from_html(html_content: str) -> str:
    """Extract readable text from HTML."""
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html_content, 'html.parser')
        for tag in soup(['script', 'style', 'nav', 'footer', 'header', 'aside']):
            tag.decompose()
        text = soup.get_text(separator='\n')
    except ImportError:
        text = re.sub(r'<script[^>]*>.*?</script>', '', html_content, flags=re.DOTALL | re.I)
        text = re.sub(r'<style[^>]*>.*?</style>', '', html_content, flags=re.DOTALL | re.I)
        text = re.sub(r'<[^>]+>', ' ', text)
        text = html_mod.unescape(text)
    lines = [line.strip() for line in text.split('\n')]
    return '\n'.join(l for l in lines if l)


# ===========================================================================
# TOOL 4: web_search
# ===========================================================================

class WebSearchInput(BaseModel):
    """Input schema for web_search."""
    model_config = ConfigDict(title="web_search")
    query: str = Field(description="Search query for CVEs, exploits, or tool docs")


class WebSearchTool(BaseTool):
    name: str = "web_search"
    description: str = (
        "Search the internet for CVE details, exploit techniques, "
        "tool documentation, default credentials, or anything else you need to research."
    )
    args_schema: Type[BaseModel] = WebSearchInput

    def _run(self, query: str) -> str:
        if _task_logger:
            _task_logger.write_section(f"WEB SEARCH: {query}")
        try:
            url = f"https://html.duckduckgo.com/html/?q={quote_plus(query)}"
            resp = requests.get(url, headers=_WEB_HEADERS, timeout=15)
            resp.raise_for_status()

            results = []
            blocks = re.findall(
                r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>.*?'
                r'<a[^>]+class="result__snippet"[^>]*>(.*?)</a>',
                resp.text, re.DOTALL,
            )

            if blocks:
                for href, title_html, snippet_html in blocks[:8]:
                    clean_title = re.sub(r'<[^>]+>', '', title_html).strip()
                    clean_snippet = re.sub(r'<[^>]+>', '', snippet_html).strip()
                    real_url = _decode_ddg_url(href)
                    if clean_title:
                        results.append(
                            f"[{len(results)+1}] {clean_title}\n"
                            f"    URL: {real_url}\n"
                            f"    {clean_snippet}"
                        )
            else:
                links = re.findall(
                    r'<a[^>]+rel="nofollow"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                    resp.text, re.DOTALL,
                )
                for href, title_html in links[:8]:
                    clean_title = re.sub(r'<[^>]+>', '', title_html).strip()
                    real_url = _decode_ddg_url(href)
                    if clean_title and 'duckduckgo' not in real_url.lower():
                        results.append(f"[{len(results)+1}] {clean_title}\n    URL: {real_url}")

            if results:
                output = f"Search results for: {query}\n\n" + '\n\n'.join(results)
            else:
                output = f"No results found for: {query}. Try different search terms."

            if _task_logger:
                _task_logger.write_section("SEARCH RESULTS", output[:2000])
            return output

        except requests.exceptions.ConnectionError:
            return f"Error: No internet connection. Cannot search for '{query}'."
        except Exception as e:
            return f"Error searching: {e}"


# ===========================================================================
# TOOL 5: web_fetch
# ===========================================================================

class WebFetchInput(BaseModel):
    """Input schema for web_fetch."""
    model_config = ConfigDict(title="web_fetch")
    url: str = Field(description="Full URL to fetch (include https://)")


class WebFetchTool(BaseTool):
    name: str = "web_fetch"
    description: str = (
        "Fetch and read a web page. Use for exploit databases, CVE details, "
        "documentation, GitHub repos, or any URL you want to read."
    )
    args_schema: Type[BaseModel] = WebFetchInput

    def _run(self, url: str) -> str:
        if _task_logger:
            _task_logger.write_section(f"WEB FETCH: {url}")

        if url.startswith('//'):
            url = 'https:' + url
        if 'duckduckgo.com/l/' in url:
            url = _decode_ddg_url(url)

        try:
            resp = requests.get(url, headers=_WEB_HEADERS, timeout=20, allow_redirects=True)
            resp.raise_for_status()

            content_type = resp.headers.get('Content-Type', '')
            if 'json' in content_type:
                try:
                    text = json.dumps(resp.json(), indent=2)
                except Exception:
                    text = resp.text
            elif 'html' in content_type or '<html' in resp.text[:500].lower():
                text = _extract_text_from_html(resp.text)
            else:
                text = resp.text

            result = truncate_output(text) if text.strip() else "(page loaded but no readable text)"
            if _task_logger:
                _task_logger.write_section("FETCH RESULT", result[:2000])
            return result

        except requests.exceptions.ConnectionError:
            return f"Error: Cannot connect to {url}"
        except requests.exceptions.HTTPError as e:
            return f"Error: HTTP {e.response.status_code} from {url}"
        except Exception as e:
            return f"Error fetching {url}: {e}"


# ===========================================================================
# TOOL 6: ask_human
# ===========================================================================

class AskHumanInput(BaseModel):
    """Input schema for ask_human."""
    model_config = ConfigDict(title="ask_human")
    question: str = Field(description="Question to ask the human operator")


class AskHumanTool(BaseTool):
    name: str = "ask_human"
    description: str = (
        "Ask the human operator a question. Use when you need "
        "credentials, confirmation, or guidance on what to try next."
    )
    args_schema: Type[BaseModel] = AskHumanInput

    def _run(self, question: str) -> str:
        print(f"\n{'=' * 60}")
        print(f"  \U0001f916 AGENT QUESTION:")
        print(f"  {question}")
        print(f"{'=' * 60}")

        if _task_logger:
            _task_logger.write_section(f"AGENT ASKS HUMAN: {question}")

        injected = _check_inject_message()
        if injected:
            answer = injected.replace("[HUMAN MESSAGE]: ", "").strip()
            print(f"  [auto-answer from inject]: {answer}")
            print(f"{'=' * 60}\n")
            if _task_logger:
                _task_logger.write_section(f"HUMAN ANSWERS (injected): {answer}")
            return f"Human response: {answer}"

        try:
            answer = input("  Your answer> ").strip()
        except (EOFError, KeyboardInterrupt):
            answer = "(no answer -- human declined)"

        print(f"{'=' * 60}\n")

        if _task_logger:
            _task_logger.write_section(f"HUMAN ANSWERS: {answer}")

        return f"Human response: {answer}"


# ===========================================================================
# TOOL 7: save_note
# ===========================================================================

class SaveNoteInput(BaseModel):
    """Input schema for save_note."""
    model_config = ConfigDict(title="save_note")
    text: str = Field(description="Finding or note to save")
    category: str = Field(
        default="finding",
        description="Category: port, service, credential, vulnerability, finding, or todo"
    )


class SaveNoteTool(BaseTool):
    name: str = "save_note"
    description: str = (
        "Save a finding, credential, or progress note. "
        "Notes persist across sessions. Use to track ports, "
        "services, credentials, vulnerabilities, and todos."
    )
    args_schema: Type[BaseModel] = SaveNoteInput
    cache_function: Optional[Callable] = lambda _args, _result: False

    def _run(self, text: str, category: str = "finding") -> str:
        notes = load_notes()
        note = {
            "text": text,
            "category": category,
            "timestamp": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
        }
        notes.append(note)
        _save_notes(notes)

        if _task_logger:
            _task_logger.write_section(f"NOTE SAVED [{category}]", text)

        return f"Note saved [{category}]: {text}"


# ===========================================================================
# TOOL REGISTRY
# ===========================================================================

def get_all_tools():
    """Return all tool instances."""
    return [
        ShellExecuteTool(),
        ShellInteractTool(),
        McpCallTool(),
        WebSearchTool(),
        WebFetchTool(),
        AskHumanTool(),
        SaveNoteTool(),
    ]
