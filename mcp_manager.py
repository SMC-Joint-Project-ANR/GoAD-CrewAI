"""
mcp_manager.py -- MCP (Model Context Protocol) server session management.

v6 changes:
  - Uses MCP_SERVERS from config.py directly (no separate mcp_config.json)
  - Removed load_mcp_config() that read from JSON file
  - get_mcp_config() now returns config dict from config.py
  - Simplified -- single source of truth for all configuration
"""

import json
import asyncio
import threading

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from config import MCP_SERVERS
from shell_manager import truncate_output

# ===========================================================================
# ASYNC EVENT LOOP (persistent background thread)
# ===========================================================================

_loop = asyncio.new_event_loop()
_loop_thread = threading.Thread(target=_loop.run_forever, daemon=True)
_loop_thread.start()


def run_async(coro):
    """Run an async coroutine from sync code."""
    future = asyncio.run_coroutine_threadsafe(coro, _loop)
    return future.result(timeout=180)


def shutdown_loop():
    """Shut down the async event loop."""
    _loop.call_soon_threadsafe(_loop.stop)


# ===========================================================================
# MCP SESSION STORAGE
# ===========================================================================

mcp_sessions = {}


# ===========================================================================
# ASYNC OPERATIONS
# ===========================================================================

async def _connect_mcp_server(server_name, command, args=None, env=None):
    """Connect to an MCP server via STDIO transport."""
    try:
        params = StdioServerParameters(command=command, args=args or [], env=env)
        transport_ctx = stdio_client(params)
        transport = await transport_ctx.__aenter__()
        read_s, write_s = transport
        session_ctx = ClientSession(read_s, write_s)
        session = await session_ctx.__aenter__()
        await session.initialize()
        mcp_sessions[server_name] = {
            'session': session,
            'session_ctx': session_ctx,
            'transport_ctx': transport_ctx,
        }
        tools = await session.list_tools()
        return {
            'status': 'connected',
            'server': server_name,
            'tools': [t.name for t in tools.tools],
        }
    except Exception as e:
        return {'status': 'error', 'message': str(e)}


async def _disconnect_mcp_server(server_name):
    """Disconnect from an MCP server."""
    if server_name not in mcp_sessions:
        return
    entry = mcp_sessions.pop(server_name)
    for ctx_name in ('session_ctx', 'transport_ctx'):
        try:
            await entry[ctx_name].__aexit__(None, None, None)
        except Exception:
            pass


async def _call_mcp_tool(server_name, tool_name, arguments):
    """Call a tool on a connected MCP server."""
    if server_name not in mcp_sessions:
        return {'error': f'Server "{server_name}" not connected. Run autoconnect first.'}
    try:
        return await mcp_sessions[server_name]['session'].call_tool(tool_name, arguments)
    except Exception as e:
        return {'error': str(e)}


async def _list_mcp_tools(server_name):
    """List tools available on a connected MCP server."""
    if server_name not in mcp_sessions:
        return {'error': f'Server "{server_name}" not connected'}
    try:
        session = mcp_sessions[server_name]['session']
        tools = await session.list_tools()
        return {
            'server': server_name,
            'tools': [{'name': t.name, 'desc': t.description} for t in tools.tools],
        }
    except Exception as e:
        return {'error': str(e)}


# ===========================================================================
# SYNC WRAPPERS (called by tools and UI)
# ===========================================================================

def mcp_connect(server_name, command, args="", env_vars=""):
    """Connect to an MCP server (sync wrapper)."""
    args_list = [a.strip() for a in args.split(',')] if args else []
    env_dict = json.loads(env_vars) if env_vars else None
    return json.dumps(
        run_async(_connect_mcp_server(server_name, command, args_list, env_dict)),
        indent=2,
    )


def mcp_call(server_name, tool_name, arguments="{}"):
    """Call a tool on an MCP server (sync wrapper)."""
    try:
        args_dict = json.loads(arguments) if arguments else {}
    except json.JSONDecodeError as e:
        return f"Error: Invalid JSON -- {e}"
    try:
        result = run_async(_call_mcp_tool(server_name, tool_name, args_dict))
        if hasattr(result, 'content'):
            parts = [item.text for item in result.content if hasattr(item, 'text')]
            return truncate_output('\n'.join(parts)) if parts else str(result)
        return truncate_output(json.dumps(result, indent=2))
    except Exception as e:
        return f"Error: {e}"


def mcp_list_tools(server_name):
    """List tools on an MCP server (sync wrapper)."""
    return json.dumps(run_async(_list_mcp_tools(server_name)), indent=2)


def mcp_list_servers():
    """List connected MCP servers."""
    if not mcp_sessions:
        return "No MCP servers connected"
    return "Connected: " + ", ".join(mcp_sessions.keys())


def mcp_disconnect_all():
    """Disconnect all MCP servers."""
    for name in list(mcp_sessions.keys()):
        try:
            run_async(_disconnect_mcp_server(name))
        except Exception:
            pass


def build_mcp_tool_summary():
    """Build a dynamic summary of connected MCP servers and their tools."""
    if not mcp_sessions:
        return "  (none connected -- run autoconnect from the menu)"
    lines = []
    for name in mcp_sessions:
        try:
            info = run_async(_list_mcp_tools(name))
            if 'tools' in info:
                tool_names = [t['name'] for t in info['tools'][:15]]
                extra = len(info['tools']) - 15
                summary = ', '.join(tool_names)
                if extra > 0:
                    summary += f" (+{extra} more)"
                lines.append(f'  "{name}": {summary}')
            else:
                lines.append(f'  "{name}": (error listing tools)')
        except Exception:
            lines.append(f'  "{name}": (connected)')
    return "\n".join(lines)


# ===========================================================================
# CONFIG ACCESS
# ===========================================================================

def get_mcp_config():
    """Return MCP server config from config.py (single source of truth)."""
    return MCP_SERVERS


def auto_connect_servers(config=None):
    """Auto-connect all servers in config."""
    config = config or MCP_SERVERS
    print("\n" + "=" * 70)
    print("CONNECTING MCP SERVERS")
    print("=" * 70)
    for name, info in config.items():
        try:
            print(f"  [{name}] Connecting...")
            args_str = ','.join(info.get('args', []))
            env_str = json.dumps(info.get('env', {})) if info.get('env') else ""
            result = json.loads(mcp_connect(name, info['command'], args_str, env_str))
            if result.get('status') == 'connected':
                tools = result.get('tools', [])
                tool_preview = ', '.join(tools[:8])
                extra = f"... +{len(tools) - 8} more" if len(tools) > 8 else ""
                print(f"  [+] {name}: {len(tools)} tools -- {tool_preview}{extra}")
            else:
                print(f"  [-] {name}: {result.get('message', '?')}")
        except Exception as e:
            print(f"  [-] {name}: {e}")
    print("=" * 70 + "\n")
