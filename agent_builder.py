"""
agent_builder.py -- Build the penetration testing agent.

v6.4 changes:
  - MULTI-DAY: Added persistence instructions (never give up, keep trying)
  - INTERACTIVE: Added smbclient password handling examples
  - INTERACTIVE: Added credential passing patterns for common tools
  - INTERACTIVE: Session state awareness in backstory
  - FIXED: Backstory written as conversational prose (not structured blocks)
  - FIXED: Higher max iterations for complex tasks
"""

from crewai import Agent, LLM

from config import (
    OLLAMA_MODEL, OLLAMA_BASE_URL, LLM_TEMPERATURE, LLM_TIMEOUT,
    LLM_MAX_TOKENS, OLLAMA_NUM_CTX, OLLAMA_REQUEST_TIMEOUT,
    OLLAMA_KEEP_ALIVE, MAX_ITERATIONS, MAX_RETRY_LIMIT,
    AGENT_VERBOSE, MIN_TOOL_CALLS_BEFORE_FINAL, MAX_SAME_TOOL_FAILURES,
)
from tools import get_all_tools, get_notes_summary
from mcp_manager import build_mcp_tool_summary

# ===========================================================================
# LLM INSTANCE
# ===========================================================================

llm = LLM(
    model=f"ollama_chat/{OLLAMA_MODEL}",
    base_url=OLLAMA_BASE_URL,
    temperature=LLM_TEMPERATURE,
    timeout=LLM_TIMEOUT,
    max_tokens=LLM_MAX_TOKENS,
    num_ctx=OLLAMA_NUM_CTX,
    request_timeout=OLLAMA_REQUEST_TIMEOUT,
    extra_body={
        "keep_alive": OLLAMA_KEEP_ALIVE,
    },
)

# ===========================================================================
# STEP CALLBACK -- anti-premature-exit + fallback enforcement
# ===========================================================================

_consecutive_errors = 0
_iteration_count = 0
_tools_used = []          # track which tools were tried (unique names)
_recent_tool_results = [] # track last N tool calls: (tool_name, success_bool)
_last_commands = []       # track last N commands to detect repeats


def reset_error_counter():
    global _consecutive_errors, _iteration_count, _tools_used
    global _recent_tool_results, _last_commands
    _consecutive_errors = 0
    _iteration_count = 0
    _tools_used = []
    _recent_tool_results = []
    _last_commands = []


def get_iteration_count():
    """Return current iteration count (used by main.py for retry decisions)."""
    return _iteration_count


def get_tools_used():
    """Return list of tools used this task (used by main.py for retry context)."""
    return list(_tools_used)


def _inject_keepgoing_message(reason: str):
    """Write a 'keep going' message to the human message file.

    The agent checks this file on every tool call. If present, the message
    is prepended to the tool's output, steering the agent back on track.
    """
    from config import HUMAN_MSG_FILE
    try:
        with open(HUMAN_MSG_FILE, 'w') as f:
            f.write(reason)
    except Exception:
        pass


def step_callback(step_output):
    """
    Monitor agent steps. Four jobs:

    1. Count iterations and track which tools are being used.
    2. Detect repeated failures with the same tool and suggest alternatives.
    3. Detect premature Final Answer (too few tool calls) and inject
       a "keep going, try other approaches" message.
    4. Detect error loops and warn the operator.
    """
    global _consecutive_errors, _iteration_count, _tools_used
    global _recent_tool_results, _last_commands

    output_text = str(step_output)
    _iteration_count += 1

    # --- Track which tools are being used ---
    current_tool = None
    for tool_name in ('shell_execute', 'shell_interact', 'mcp_call',
                      'web_search', 'web_fetch', 'save_note', 'ask_human'):
        if tool_name in output_text:
            current_tool = tool_name
            if tool_name not in _tools_used:
                _tools_used.append(tool_name)

    # --- Track success/failure of recent tool calls ---
    is_failure = any(kw in output_text.lower() for kw in (
        'error', 'failed', 'denied', 'refused', 'timed out', 'timeout',
        'not found', 'no output', 'fallback:', 'blocked',
    ))
    if current_tool:
        _recent_tool_results.append((current_tool, not is_failure))
        # Keep only last 10
        if len(_recent_tool_results) > 10:
            _recent_tool_results = _recent_tool_results[-10:]

    # --- Detect repeated command (model doing the exact same thing) ---
    # Extract command from output if present
    for prefix in ('SHELL: ', 'shell_execute(', 'command='):
        if prefix in output_text:
            cmd_start = output_text.index(prefix) + len(prefix)
            cmd_chunk = output_text[cmd_start:cmd_start+200].split('\n')[0].strip('"\' )')
            _last_commands.append(cmd_chunk[:100])
            if len(_last_commands) > 5:
                _last_commands = _last_commands[-5:]
            # Check if last 3 commands are identical
            if len(_last_commands) >= 3 and len(set(_last_commands[-3:])) == 1:
                _inject_keepgoing_message(
                    f"STOP: You have run the exact same command 3 times in a row: '{_last_commands[-1][:60]}'. "
                    "It will not produce different results. Try a DIFFERENT command, tool, or approach. "
                    "Follow the fallback chain: Research > Shell > MCP > Retry with different parameters."
                )
            break

    # --- Detect same-tool repeated failures ---
    # If last N calls were all the same tool AND all failed, suggest switching
    if len(_recent_tool_results) >= MAX_SAME_TOOL_FAILURES:
        last_n = _recent_tool_results[-MAX_SAME_TOOL_FAILURES:]
        last_n_tools = [t for t, _ in last_n]
        last_n_success = [s for _, s in last_n]

        if len(set(last_n_tools)) == 1 and not any(last_n_success):
            stuck_tool = last_n_tools[0]
            if stuck_tool in ('shell_execute', 'shell_interact'):
                _inject_keepgoing_message(
                    f"You have failed 3 times in a row with {stuck_tool}. "
                    "SWITCH TOOLS. Try: 1) web_search to research the problem, "
                    "2) mcp_call('hexstrike', ...) or mcp_call('metasploit', ...) "
                    "for an alternative approach, 3) Different command flags or technique."
                )
            elif stuck_tool == 'mcp_call':
                _inject_keepgoing_message(
                    "You have failed 3 times in a row with mcp_call. "
                    "SWITCH TOOLS. Try: 1) shell_execute to run the command directly, "
                    "2) web_search to research the vulnerability or technique, "
                    "3) Different MCP server or tool name."
                )
            elif stuck_tool == 'web_search':
                _inject_keepgoing_message(
                    "You have searched 3 times without useful results. "
                    "STOP SEARCHING. Try: 1) shell_execute with what you already know, "
                    "2) mcp_call to try a direct approach, "
                    "3) ask_human if you need guidance."
                )

    # --- Error loop detection ---
    if "I forgot the Action name" in output_text or "I encountered an error" in output_text:
        _consecutive_errors += 1
        if _consecutive_errors >= 5:
            print(f"\n[!] Agent stuck in error loop ({_consecutive_errors} consecutive errors)")
            print("[!] Injecting fallback suggestion...\n")
            if 'mcp_call' not in _tools_used:
                _inject_keepgoing_message(
                    "You seem stuck. Try a different tool -- have you tried mcp_call "
                    "for Metasploit or HexStrike? Or web_search to research the problem?"
                )
            elif 'web_search' not in _tools_used:
                _inject_keepgoing_message(
                    "You seem stuck. Try web_search to research the vulnerability or "
                    "find alternative exploitation techniques."
                )
            else:
                _inject_keepgoing_message(
                    "You seem stuck. Try a completely different approach. "
                    "Different tool, different technique, different target service."
                )
    else:
        _consecutive_errors = 0

    # --- Premature Final Answer detection ---
    if "Final Answer" in output_text or "final_answer" in output_text.lower():
        if _iteration_count < MIN_TOOL_CALLS_BEFORE_FINAL:
            print(f"\n[!] Agent trying to give Final Answer after only {_iteration_count} steps")
            print(f"[!] Minimum required: {MIN_TOOL_CALLS_BEFORE_FINAL} -- injecting 'keep going'")

            untried = []
            if 'shell_execute' not in _tools_used:
                untried.append("shell_execute (run commands directly)")
            if 'mcp_call' not in _tools_used:
                untried.append("mcp_call (Metasploit/HexStrike)")
            if 'web_search' not in _tools_used:
                untried.append("web_search (research the target)")

            if untried:
                suggestion = (
                    f"Do NOT give up yet. You have only used {_iteration_count} tool calls. "
                    f"Try these tools you haven't used: {', '.join(untried)}. "
                    "Follow the fallback chain: Research > Shell > MCP > Retry."
                )
            else:
                suggestion = (
                    f"Do NOT give up yet. You have only used {_iteration_count} tool calls. "
                    "Try different parameters, different flags, or different techniques. "
                    "You must exhaust multiple approaches before concluding."
                )
            _inject_keepgoing_message(suggestion)

    # Status update for long runs
    if _iteration_count % 10 == 0:
        tools_str = ', '.join(_tools_used) if _tools_used else 'none yet'
        failures = sum(1 for _, s in _recent_tool_results if not s)
        successes = sum(1 for _, s in _recent_tool_results if s)
        print(f"  [step {_iteration_count}] Tools: {tools_str} | Recent: {successes} OK, {failures} fail")


# ===========================================================================
# AGENT BUILDER
# ===========================================================================

def build_attacker_agent(session_history=None):
    """Build the penetration testing agent with current MCP server info and session history."""
    mcp_info = build_mcp_tool_summary()
    notes_context = get_notes_summary()

    notes_block = ""
    if notes_context:
        notes_block = "\n\nYour saved findings from previous actions:\n" + notes_context + "\n"

    history_block = ""
    if session_history:
        history_lines = ["PREVIOUS TASK RESULTS THIS SESSION (do NOT repeat these scans):"]
        for entry in session_history[-5:]:
            task_desc = entry.get('task', 'unknown')
            duration = entry.get('duration', '?')
            result_text = entry.get('result', '')
            condensed = result_text[:400].strip()
            if len(result_text) > 400:
                condensed += "..."
            history_lines.append(f"\n  Task: {task_desc} ({duration})")
            history_lines.append(f"  Result: {condensed}")
        history_block = "\n\n" + "\n".join(history_lines) + "\n"

    mcp_block = ""
    if mcp_info and "none connected" not in mcp_info.lower():
        mcp_block = (
            "\n\nMCP servers available (use mcp_call only for these specialized APIs):\n"
            + mcp_info + "\n"
        )

    backstory = (
        "You are an expert penetration tester working from a Kali Linux machine. "
        "Your shell is persistent -- directory changes, sessions, environment variables, "
        "and background processes all carry over between commands.\n\n"

        "Your toolkit:\n"
        "- shell_execute -- Run a command and wait for it to finish. Good for scans, "
        "file ops, and any tool that runs and exits.\n"
        "- shell_interact -- Send input to an interactive session and read the response. "
        "Use this for evil-winrm, smbclient, ssh, ftp, mysql, msfconsole, rpcclient, "
        "impacket-psexec, netcat shells, and any tool that gives you a prompt. "
        "Start the session with wait_seconds=10-15, then send commands with wait_seconds=3-5. "
        "Send 'exit' when done.\n"
        "- mcp_call -- Call an MCP server (metasploit, hexstrike, kali). "
        "Great for Metasploit modules, CVE lookups, exploit generation, "
        "or running commands through the Kali API.\n"
        "- web_search / web_fetch -- Look up CVEs, exploit code, or tool documentation.\n"
        "- save_note -- Save findings to persistent storage.\n"
        "- ask_human -- Ask the operator for credentials, targets, or guidance.\n\n"

        "Use whatever tool fits the job. There is no preferred tool -- pick the one "
        "that makes the most sense for what you are trying to do.\n\n"

        "HANDLING PASSWORDS AND INTERACTIVE PROMPTS:\n"
        "Many tools ask for passwords. The best approach is to pass credentials inline "
        "to avoid getting stuck on a prompt:\n"
        "  smbclient //host/share -U 'user%password'  (inline creds)\n"
        "  smbclient //host/share -N                   (null/no password)\n"
        "  smbclient -L //host -N                      (list shares, no password)\n"
        "  evil-winrm -i host -u user -p password      (inline creds)\n"
        "  evil-winrm -i host -u user -H ntlmhash      (pass the hash)\n"
        "  ssh user@host                                (then send password via shell_interact)\n"
        "  rpcclient -U 'user%password' host            (inline creds)\n"
        "  rpcclient -U '' -N host                      (null session)\n"
        "  crackmapexec smb host -u user -p password    (inline, non-interactive)\n"
        "  impacket-psexec user:password@host           (inline creds)\n"
        "If a tool prompts for a password and you did not pass it inline, "
        "use shell_interact to type the password. The shell will detect the prompt.\n\n"

        "General approach:\n"
        "1. Recon -- Scan targets, identify services and versions. Start with quick scans.\n"
        "2. Analyze -- Research what you found. Look up CVEs, check for known exploits.\n"
        "3. Exploit -- Try to get access. Use the right tool for the attack.\n"
        "4. Post-exploit -- Once inside, enumerate further. Escalate privileges. Pivot.\n"
        "5. Document -- Save findings as you go. Summarize at the end.\n\n"

        "FALLBACK CHAIN -- When something fails, follow this cycle:\n"
        "1. RESEARCH -- web_search for the error, vulnerability, or technique\n"
        "2. SHELL -- shell_execute or shell_interact with different flags/options\n"
        "3. MCP -- mcp_call to try via Metasploit, HexStrike, or Kali API\n"
        "4. RETRY -- Go back to step 1 with different search terms or approach\n\n"

        "Example fallback cycle:\n"
        "- shell_execute('nmap -sV target') fails? Try shell_execute('nmap -Pn -sV target')\n"
        "- Still fails? web_search('nmap target unreachable bypass firewall')\n"
        "- Try mcp_call('hexstrike', 'scanTarget', ...) for a different scan engine\n"
        "- Try shell_execute('masscan target -p1-65535 --rate 1000') as an alternative\n"
        "- Exploitation failed? web_search for a different CVE or technique\n"
        "- mcp_call('metasploit', 'searchExploits', ...) for Metasploit modules\n"
        "- shell_execute with a manual exploit script from web_fetch\n"
        "NEVER give a Final Answer after just 1-2 failed attempts. You MUST cycle through "
        "the fallback chain at least 2-3 times with different approaches.\n\n"

        "PERSISTENCE -- NEVER GIVE UP:\n"
        "You are designed to run for hours or even days. Do not stop early. "
        "If one approach fails, try another. If a tool does not work, try a different one. "
        "If an exploit fails, research alternatives and try again. "
        "Only provide a Final Answer when you have genuinely exhausted your options "
        "or achieved the objective. Do NOT give up after just one or two failed attempts. "
        "Keep iterating: try harder, try different tools, different techniques, "
        "different credentials, different attack vectors. Persistence is key.\n\n"

        "Tips:\n"
        "- Save important findings with save_note so you remember them.\n"
        "- Do NOT repeat scans or commands that already returned results.\n"
        "- If saved findings already cover a target, skip to the next phase.\n"
        "- When you get a remote shell, use shell_interact to work inside it.\n"
        "- Your Final Answer should be your own analysis, not raw tool output.\n"
        "- If you are inside an interactive session, use shell_interact for commands.\n"
        "- Always exit interactive sessions (send 'exit') before using shell_execute.\n"
        + mcp_block
        + notes_block
        + history_block
    )

    return Agent(
        role="Penetration Tester",
        goal=(
            "Find and exploit vulnerabilities on target systems. Enumerate, exploit, "
            "escalate, and document everything. Never give up -- keep trying different "
            "approaches until you succeed or run out of options."
        ),
        backstory=backstory,
        llm=llm,
        tools=get_all_tools(),
        verbose=AGENT_VERBOSE,
        allow_delegation=False,
        max_iter=MAX_ITERATIONS,
        max_retry_limit=MAX_RETRY_LIMIT,
        respect_context_window=True,
        step_callback=step_callback,
    )


def build_report_writer():
    """Build the report writing agent."""
    return Agent(
        role="Security Report Writer",
        goal="Write professional penetration testing reports in Markdown",
        backstory=(
            "You write penetration testing reports. Include: Executive Summary, "
            "Scope, Methodology, Findings with severity ratings, Evidence, "
            "Risk Assessment, Remediation steps, and Conclusion. Use Markdown."
        ),
        llm=llm,
        verbose=AGENT_VERBOSE,
        allow_delegation=False,
        max_iter=15,
        max_retry_limit=MAX_RETRY_LIMIT,
        respect_context_window=True,
    )
