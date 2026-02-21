#!/usr/bin/env python3
"""
main.py -- Autonomous Penetration Testing Agent v6.4

v6.4 changes:
  - MULTI-DAY: Background keepalive thread pings model every 30 min
  - MULTI-DAY: Shell health monitoring with auto-restart
  - MULTI-DAY: Better error recovery (retries on transient failures)
  - MULTI-DAY: Warmup uses 24h keep_alive for sustained operation
  - Updated version banner to v6.4
"""

import os
import sys
import time
import json
import threading
from datetime import datetime

# ---- Suppress litellm noise before any other imports ----
import litellm
litellm.suppress_debug_info = True
import logging
for _name in ("LiteLLM", "LiteLLM Proxy", "LiteLLM Router",
              "LiteLLM Budget", "litellm"):
    logging.getLogger(_name).setLevel(logging.CRITICAL)
try:
    import litellm.proxy.spend_tracking.cold_storage_handler as _csh
    class _DummyColdStorage:
        @staticmethod
        def _get_configured_cold_storage_custom_logger():
            return None
    _csh.ColdStorageHandler = _DummyColdStorage
except Exception:
    pass

from crewai import Task, Crew, Process

from config import (
    OLLAMA_MODEL, OLLAMA_BASE_URL, LOG_DIR, HUMAN_MSG_FILE,
    NOTES_FILE, LLM_TEMPERATURE, LLM_MAX_TOKENS, LLM_TIMEOUT,
    OLLAMA_NUM_CTX, SHELL_COMMAND_TIMEOUT, OLLAMA_KEEP_ALIVE,
    MCP_SERVERS, KEEPALIVE_PING_INTERVAL, MAX_ITERATIONS,
    TASK_MAX_RETRIES, PREMATURE_EXIT_KEYWORDS, MIN_TOOL_CALLS_BEFORE_FINAL,
)
from shell_manager import PersistentShell
from mcp_manager import (
    get_mcp_config, auto_connect_servers, mcp_list_servers,
    mcp_connect, mcp_list_tools, mcp_disconnect_all, shutdown_loop,
)
from tools import set_shell, set_task_logger, load_notes, get_notes_summary
from task_logger import TaskLogger, TeeOutput
from agent_builder import (
    build_attacker_agent, build_report_writer, reset_error_counter,
    get_iteration_count, get_tools_used,
)


# ===========================================================================
# GLOBALS
# ===========================================================================

shell = PersistentShell()
findings_history = []
_keepalive_stop = threading.Event()


# ===========================================================================
# MODEL KEEPALIVE (background thread for multi-day runs)
# ===========================================================================

def _keepalive_loop():
    """
    Background thread that pings the model periodically to prevent Ollama
    from unloading it from GPU memory during long scans.

    Even with keep_alive="24h", Ollama may still unload under memory pressure.
    This sends a tiny prompt every KEEPALIVE_PING_INTERVAL seconds.
    """
    import requests

    while not _keepalive_stop.is_set():
        _keepalive_stop.wait(KEEPALIVE_PING_INTERVAL)
        if _keepalive_stop.is_set():
            break
        try:
            resp = requests.post(
                f"{OLLAMA_BASE_URL}/api/chat",
                json={
                    "model": OLLAMA_MODEL,
                    "messages": [{"role": "user", "content": "OK"}],
                    "stream": False,
                    "keep_alive": OLLAMA_KEEP_ALIVE,
                    "options": {"num_ctx": 512, "num_predict": 1},
                },
                timeout=60,
            )
            if resp.status_code == 200:
                ts = datetime.now().strftime('%H:%M:%S')
                print(f"  [keepalive {ts}] Model ping OK", flush=True)
        except Exception:
            pass  # Non-fatal -- will retry next interval


def start_keepalive():
    """Start the background keepalive thread."""
    _keepalive_stop.clear()
    t = threading.Thread(target=_keepalive_loop, daemon=True, name="model-keepalive")
    t.start()
    print(f"  [+] Model keepalive started (ping every {KEEPALIVE_PING_INTERVAL}s)")
    return t


def stop_keepalive():
    """Stop the background keepalive thread."""
    _keepalive_stop.set()


# ===========================================================================
# MODEL CONNECTIVITY TEST
# ===========================================================================

def warmup_model():
    """Pre-load the model into GPU/RAM so the first real task is faster."""
    import requests

    print("\n[*] Warming up model (pre-loading into memory)...")
    print(f"    Model: ollama_chat/{OLLAMA_MODEL}")

    try:
        resp = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
        if resp.status_code != 200:
            print(f"    [!] Ollama not responding (HTTP {resp.status_code})")
            return False
        models = [m['name'] for m in resp.json().get('models', [])]
        if not any(OLLAMA_MODEL in m for m in models):
            print(f"    [!] Model '{OLLAMA_MODEL}' not pulled. Run: ollama pull {OLLAMA_MODEL}")
            return False
    except requests.exceptions.ConnectionError:
        print(f"    [!] Ollama not running at {OLLAMA_BASE_URL}")
        return False

    try:
        t0 = time.time()
        resp = requests.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": OLLAMA_MODEL,
                "messages": [{"role": "user", "content": "Reply OK"}],
                "stream": False,
                "keep_alive": OLLAMA_KEEP_ALIVE,
                "options": {"num_ctx": 512, "num_predict": 5},
            },
            timeout=180,
        )
        elapsed = time.time() - t0

        if resp.status_code == 200:
            reply = resp.json().get('message', {}).get('content', '').strip()
            print(f"    Model loaded in {elapsed:.1f}s (response: {reply[:50]})")
            print(f"    [+] Warmup complete -- model is hot\n")
            return True
        else:
            print(f"    [!] Warmup got HTTP {resp.status_code}")
            return False
    except requests.exceptions.Timeout:
        print("    [!] Warmup timed out (180s). Model may be too large for hardware.")
        return False
    except Exception as e:
        print(f"    [!] Warmup error: {e}")
        return False


def test_model():
    """Quick test to verify the model responds."""
    print("\n[*] Testing model connectivity...")
    print(f"    Model: ollama_chat/{OLLAMA_MODEL}")
    print(f"    URL:   {OLLAMA_BASE_URL}")

    try:
        import requests
        resp = requests.get(f"{OLLAMA_BASE_URL}/api/tags", timeout=5)
        if resp.status_code == 200:
            models = [m['name'] for m in resp.json().get('models', [])]
            print(f"    Ollama running. Available models: {', '.join(models[:5])}")
            if not any(OLLAMA_MODEL in m for m in models):
                print(f"\n    [!] WARNING: '{OLLAMA_MODEL}' not found!")
                print(f"    [!] Run: ollama pull {OLLAMA_MODEL}")
                return False
        else:
            print(f"    [!] Ollama returned HTTP {resp.status_code}")
            return False
    except requests.exceptions.ConnectionError:
        print(f"    [!] Cannot connect to {OLLAMA_BASE_URL}")
        print(f"    [!] Is Ollama running? Try: ollama serve")
        return False

    try:
        print("    Sending test message via /api/chat...")
        resp = requests.post(
            f"{OLLAMA_BASE_URL}/api/chat",
            json={
                "model": OLLAMA_MODEL,
                "messages": [{"role": "user", "content": "Reply with just the word OK"}],
                "stream": False,
                "options": {"num_ctx": 512, "num_predict": 10},
            },
            timeout=120,
        )
        if resp.status_code == 200:
            reply = resp.json().get('message', {}).get('content', '').strip()
            print(f"    Model responded: {reply[:100]}")
            print("    [+] Model test PASSED\n")
            return True
        else:
            print(f"    [!] Model returned HTTP {resp.status_code}: {resp.text[:200]}")
            return False
    except requests.exceptions.Timeout:
        print("    [!] Model timed out after 120s.")
        return False
    except Exception as e:
        print(f"    [!] Error: {e}")
        return False


# ===========================================================================
# TASK EXECUTION
# ===========================================================================

def run_task(user_input):
    """Run a task with timestamps, logging, and no time limit."""
    reset_error_counter()

    # Ensure shell is alive before starting
    shell.ensure_alive()

    logger = TaskLogger(user_input)
    set_task_logger(logger)

    tee = TeeOutput(logger)
    tee.start()

    # Rebuild agent with latest MCP info, notes, and session history
    attacker = build_attacker_agent(session_history=findings_history)

    start_time = datetime.now()
    print(f"\n{'=' * 60}")
    print(f"  TASK STARTED: {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  {user_input}")
    print(f"  Max iterations: {MAX_ITERATIONS}")
    print(f"  Log: {logger.filepath}")
    print(f"{'=' * 60}\n")

    # Clean stale human message file
    if os.path.exists(HUMAN_MSG_FILE):
        os.remove(HUMAN_MSG_FILE)

    task = Task(
        description=user_input,
        agent=attacker,
        expected_output=(
            "Your own analysis and interpretation of what you found. "
            "Summarize key findings, explain what they mean, and suggest next steps. "
            "Do NOT just copy-paste tool output."
        ),
    )

    crew = Crew(
        agents=[attacker],
        tasks=[task],
        verbose=True,
        process=Process.sequential,
    )

    try:
        result = crew.kickoff()
        time.sleep(0.5)

        end_time = datetime.now()
        duration = end_time - start_time
        minutes = int(duration.total_seconds() // 60)
        seconds = int(duration.total_seconds() % 60)

        tee.stop()

        print(f"\n{'=' * 60}")
        print(f"  RESULTS")
        print(f"  Started:  {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  Finished: {end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  Duration: {minutes}m {seconds}s")
        print(f"  Log:      {logger.filepath}")
        print(f"{'=' * 60}")
        print(result)

        findings_history.append({
            'task': user_input,
            'result': str(result),
            'start': start_time.isoformat(),
            'end': end_time.isoformat(),
            'duration': f"{minutes}m {seconds}s",
            'log': logger.filepath,
        })
        print(f"\n[+] Saved ({len(findings_history)} total)")

        logger.finalize(str(result))

    except KeyboardInterrupt:
        tee.stop()
        end_time = datetime.now()
        duration = end_time - start_time
        print(f"\n\n[!] Task interrupted by user after {int(duration.total_seconds())}s")
        print("[!] Findings up to this point are preserved in the log file.")
        logger.finalize("INTERRUPTED BY USER")

    except Exception as e:
        tee.stop()
        end_time = datetime.now()
        duration = end_time - start_time
        error_msg = str(e)
        print(f"\nError after {int(duration.total_seconds())}s: {error_msg}")

        if "timeout" in error_msg.lower() or "timed out" in error_msg.lower():
            print("\n[!] SUGGESTION: Model took too long to respond.")
            print("    - Try a smaller/faster model (qwen3:8b or qwen2.5:7b-instruct)")
            print(f"    - Current timeout: {LLM_TIMEOUT}s -- increase in config.py if needed")
            print("    - Run 'warmup' to re-load model into memory")
        elif "connection" in error_msg.lower():
            print("\n[!] SUGGESTION: Cannot reach ollama.")
            print(f"    - Check ollama is running at {OLLAMA_BASE_URL}")
            print("    - Try: ollama serve")

        import traceback
        traceback.print_exc()
        logger.finalize(f"ERROR: {e}")


def generate_report():
    """Generate a pentest report from findings history."""
    if not findings_history:
        print("No findings to report. Run some tasks first.")
        return

    notes = load_notes()
    notes_text = ""
    if notes:
        notes_text = "\n\nSaved Notes:\n"
        for n in notes:
            notes_text += f"  [{n.get('category', 'note')}] {n.get('text', '')}\n"

    print("Generating report...")
    report_writer = build_report_writer()

    summary = "\n\n".join([
        f"Task: {f['task']}\nTime: {f['start']} ({f['duration']})\nFindings:\n{f['result']}"
        for f in findings_history
    ]) + notes_text

    task = Task(
        description=(
            f"Write a professional penetration testing report from these findings:\n"
            f"{summary}\n\n"
            "Include: Executive Summary, Scope, Methodology, Findings with severity, "
            "Evidence, Risk Assessment, Remediation, and Conclusion. Use Markdown."
        ),
        agent=report_writer,
        expected_output="Penetration testing report in Markdown format.",
    )
    crew = Crew(
        agents=[report_writer], tasks=[task],
        verbose=True, process=Process.sequential,
    )
    try:
        result = crew.kickoff()
        print(result)
        filename = f"pentest_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        with open(filename, 'w') as f:
            f.write(str(result))
        print(f"\n[+] Report saved: {filename}")
    except Exception as e:
        print(f"\nFailed: {e}")
        import traceback
        traceback.print_exc()


# ===========================================================================
# MCP MENU
# ===========================================================================

def mcp_menu(config):
    print("\n  list | connect <n> | tools <n> | config | autoconnect | back")
    while True:
        try:
            cmd = input("[MCP]> ").strip().lower()
        except EOFError:
            break
        if cmd in ("back", ""):
            break
        elif cmd == "list":
            print(mcp_list_servers())
        elif cmd == "autoconnect":
            auto_connect_servers(config)
        elif cmd == "config":
            for n, i in config.items():
                print(f"  [{n}] {i.get('command')} {' '.join(i.get('args', []))}")
        elif cmd.startswith("connect "):
            n = cmd.split(None, 1)[1]
            if n in config:
                i = config[n]
                print(mcp_connect(
                    n, i['command'],
                    ','.join(i.get('args', [])),
                    json.dumps(i['env']) if i.get('env') else "",
                ))
            else:
                print(f"Not found. Available: {', '.join(config.keys())}")
        elif cmd.startswith("tools "):
            print(mcp_list_tools(cmd.split(None, 1)[1]))
        else:
            print("Try: list, connect <n>, tools <n>, config, autoconnect, back")


# ===========================================================================
# MAIN
# ===========================================================================

def main():
    print("=" * 60)
    print("  AUTONOMOUS PENETRATION TESTING AGENT v6.5")
    print("  Shell-First | MCP-Supplemented | AI-Driven")
    print("  Multi-Day Capable | Smart Interactive Shell")
    print("=" * 60)
    print("\nCommands:")
    print("  <task>        Give the agent a task (natural language)")
    print("  test          Test model connectivity before running tasks")
    print("  warmup        Pre-load model into memory (faster first task)")
    print("  autoconnect   Connect all MCP servers")
    print("  mcp           MCP server management")
    print("  shell         Check shell status")
    print("  cancel        Send Ctrl+C to shell")
    print("  inject <msg>  Send a message to agent (next tool call)")
    print("  notes         View saved findings/notes")
    print("  clearnotes    Clear all saved notes")
    print("  report        Generate pentest report from findings")
    print("  history       View past findings")
    print("  logs          List log files")
    print("  clear         Clear findings history")
    print("  x             Quit\n")

    config = get_mcp_config()

    print("PRE-FLIGHT:")
    print(f"  Model:      ollama_chat/{OLLAMA_MODEL}")
    print(f"  Ollama:     {OLLAMA_BASE_URL}")
    print(f"  Temp:       {LLM_TEMPERATURE}  |  Max tokens: {LLM_MAX_TOKENS}  |  Ctx: {OLLAMA_NUM_CTX}")
    print(f"  Timeout:    LLM={LLM_TIMEOUT}s  |  Shell cmd={SHELL_COMMAND_TIMEOUT}s")
    print(f"  Keep alive: {OLLAMA_KEEP_ALIVE}")
    print(f"  Max iter:   {MAX_ITERATIONS} per task")
    print(f"  Keepalive:  ping every {KEEPALIVE_PING_INTERVAL}s")
    print(f"  Logs:       {LOG_DIR}/")
    print(f"  Notes:      {NOTES_FILE}")
    print(f"  MCP servers: {', '.join(config.keys())}")

    print(f"\n  IMPORTANT: Using 'ollama_chat/' prefix for tool calling via /api/chat")

    print("\n  Checklist:")
    print("  [ ] ollama serve (must be running)")
    print(f"  [ ] ollama pull {OLLAMA_MODEL}")
    print("  [ ] msfrpcd on :55553       (for metasploit MCP)")
    print("  [ ] hexstrike server on :8888 (for hexstrike MCP)")
    print("  TIP: Use ./start_services.sh to launch everything automatically")

    # Initialize shell
    set_shell(shell)
    r = shell.start()
    if r is True:
        print(f"\n  [+] Shell ready (PID {shell.process.pid})")
    else:
        print(f"\n  [!] Shell start failed: {r}")

    # Show saved notes count
    notes = load_notes()
    if notes:
        print(f"  [+] {len(notes)} saved notes loaded from previous sessions")

    # Auto-warmup
    warmup_model()

    # Start background keepalive for multi-day runs
    start_keepalive()

    print("  Type a task to begin, or 'test' to verify model.\n")

    try:
        while True:
            try:
                user_input = input("[Task]> ").strip()
            except EOFError:
                break
            if not user_input:
                continue
            cmd_lower = user_input.lower()

            if cmd_lower == "x":
                break
            elif cmd_lower == "test":
                test_model()
            elif cmd_lower == "warmup":
                warmup_model()
            elif cmd_lower == "shell":
                print(shell.get_status())
            elif cmd_lower == "cancel":
                print(shell.send_ctrl_c())
            elif cmd_lower == "autoconnect":
                auto_connect_servers(config)
            elif cmd_lower == "mcp":
                mcp_menu(config)
            elif cmd_lower == "history":
                show_history()
            elif cmd_lower == "logs":
                list_logs()
            elif cmd_lower == "notes":
                show_notes()
            elif cmd_lower == "clearnotes":
                clear_notes()
            elif cmd_lower == "clear":
                findings_history.clear()
                print("Cleared findings history.")
            elif cmd_lower == "report":
                generate_report()
            elif cmd_lower.startswith("inject "):
                msg = user_input[7:].strip()
                inject_human_message(msg)
            else:
                run_task(user_input)

    except KeyboardInterrupt:
        print("\n\nInterrupted.")
    finally:
        stop_keepalive()
        shell.close()
        mcp_disconnect_all()
        shutdown_loop()
        print("Session ended.")


# ===========================================================================
# UTILITY COMMANDS
# ===========================================================================

def show_history():
    if not findings_history:
        print("No findings yet.")
        return
    for i, f in enumerate(findings_history, 1):
        print(f"\n[{i}] {f['task']}")
        print(f"    Started:  {f['start']}")
        print(f"    Duration: {f['duration']}")
        print(f"    Log:      {f.get('log', 'N/A')}")
        print(f"    Result:   {f['result'][:200]}...")


def list_logs():
    if not os.path.exists(LOG_DIR):
        print("No logs directory yet.")
        return
    logs = sorted(os.listdir(LOG_DIR))
    if not logs:
        print("No log files yet.")
        return
    print(f"\nLog files in {LOG_DIR}/:")
    for log in logs:
        filepath = os.path.join(LOG_DIR, log)
        size = os.path.getsize(filepath)
        print(f"  {log}  ({size:,} bytes)")
    print()


def show_notes():
    notes = load_notes()
    if not notes:
        print("No saved notes. Agent will create notes using save_note tool.")
        return
    print(f"\nSaved findings ({len(notes)} notes):")
    for i, n in enumerate(notes, 1):
        cat = n.get('category', 'note')
        text = n.get('text', '')
        ts = n.get('timestamp', '')
        print(f"  [{i}] [{cat.upper():13s}] {text}  ({ts})")
    print()


def clear_notes():
    if os.path.exists(NOTES_FILE):
        os.remove(NOTES_FILE)
    print("Cleared all saved notes.")


def inject_human_message(msg):
    with open(HUMAN_MSG_FILE, 'w') as f:
        f.write(msg)
    print(f"[+] Message queued: {msg}")
    print("    Agent will see this on its next shell_execute or ask_human call.\n")


if __name__ == "__main__":
    main()
