#!/bin/bash
# ===========================================================================
# start_services.sh -- Pre-launch all services for the pentest agent
#
# Starts: Ollama, msfrpcd, HexStrike, Kali MCP server
# Then activates venv and launches main.py
#
# Usage:
#   chmod +x start_services.sh
#   ./start_services.sh            # start everything + launch agent
#   ./start_services.sh --no-agent # start services only, don't launch agent
#   ./start_services.sh --stop     # stop all background services
# ===========================================================================

set -e

AI_DIR="/home/createuser/Desktop/AI"
MCP_DIR="$AI_DIR/MCP"
VENV_DIR="$AI_DIR/venv"
LOG_DIR="$AI_DIR/logs/services"

# Service config
OLLAMA_URL="http://localhost:11434"
MSF_PORT=55553
MSF_USER="msf"
MSF_PASSWORD="yourpassword"
HEXSTRIKE_PORT=8888
KALI_MCP_PORT=5000

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

mkdir -p "$LOG_DIR"

# ===========================================================================
# HELPERS
# ===========================================================================

info()  { echo -e "  ${CYAN}[*]${NC} $1"; }
ok()    { echo -e "  ${GREEN}[+]${NC} $1"; }
warn()  { echo -e "  ${YELLOW}[!]${NC} $1"; }
fail()  { echo -e "  ${RED}[-]${NC} $1"; }

is_port_open() {
    # Returns 0 if port is listening
    ss -tlnp 2>/dev/null | grep -q ":$1 " 2>/dev/null
}

wait_for_port() {
    local port=$1 name=$2 max_wait=${3:-30}
    local elapsed=0
    while [ $elapsed -lt $max_wait ]; do
        if is_port_open "$port"; then
            return 0
        fi
        sleep 1
        elapsed=$((elapsed + 1))
    done
    return 1
}

# ===========================================================================
# STOP MODE
# ===========================================================================

stop_services() {
    echo ""
    echo "=========================================="
    echo "  STOPPING SERVICES"
    echo "=========================================="

    # msfrpcd
    if pgrep -f "msfrpcd" > /dev/null 2>&1; then
        info "Stopping msfrpcd..."
        pkill -f "msfrpcd" 2>/dev/null && ok "msfrpcd stopped" || warn "Could not stop msfrpcd"
    fi

    # HexStrike
    if pgrep -f "hexstrike" > /dev/null 2>&1; then
        info "Stopping HexStrike..."
        pkill -f "hexstrike" 2>/dev/null && ok "HexStrike stopped" || warn "Could not stop HexStrike"
    fi

    # Kali MCP server
    if pgrep -f "mcp_server.py" > /dev/null 2>&1; then
        info "Stopping Kali MCP server..."
        pkill -f "mcp_server.py" 2>/dev/null && ok "Kali MCP stopped" || warn "Could not stop Kali MCP"
    fi

    echo ""
    ok "Services stopped."
    exit 0
}

# ===========================================================================
# SERVICE LAUNCHERS
# ===========================================================================

start_ollama() {
    info "Checking Ollama..."
    if curl -s "$OLLAMA_URL/api/tags" > /dev/null 2>&1; then
        ok "Ollama already running"
        return 0
    fi

    info "Starting Ollama..."
    ollama serve > "$LOG_DIR/ollama.log" 2>&1 &
    disown

    if wait_for_port 11434 "Ollama" 15; then
        ok "Ollama started"
    else
        fail "Ollama failed to start (check $LOG_DIR/ollama.log)"
        return 1
    fi
}

start_msfrpcd() {
    info "Checking msfrpcd on port $MSF_PORT..."
    if is_port_open "$MSF_PORT"; then
        ok "msfrpcd already running"
        return 0
    fi

    if ! command -v msfrpcd > /dev/null 2>&1; then
        warn "msfrpcd not found -- skipping (Metasploit MCP won't work)"
        return 0
    fi

    info "Starting msfrpcd..."
    msfrpcd -P "$MSF_PASSWORD" -U "$MSF_USER" -p "$MSF_PORT" -S \
        > "$LOG_DIR/msfrpcd.log" 2>&1 &
    disown

    if wait_for_port "$MSF_PORT" "msfrpcd" 20; then
        ok "msfrpcd started on port $MSF_PORT"
    else
        warn "msfrpcd slow to start (may still be loading, check $LOG_DIR/msfrpcd.log)"
    fi
}

start_hexstrike() {
    info "Checking HexStrike on port $HEXSTRIKE_PORT..."
    if is_port_open "$HEXSTRIKE_PORT"; then
        ok "HexStrike already running"
        return 0
    fi

    local hexstrike_dir="$AI_DIR/hexstrike-ai"
    if [ ! -d "$hexstrike_dir" ]; then
        warn "HexStrike directory not found at $hexstrike_dir -- skipping"
        return 0
    fi

    info "Starting HexStrike server..."
    cd "$hexstrike_dir"
    python3 hexstrike_server.py --port "$HEXSTRIKE_PORT" \
        > "$LOG_DIR/hexstrike.log" 2>&1 &
    disown
    cd "$AI_DIR"

    if wait_for_port "$HEXSTRIKE_PORT" "HexStrike" 15; then
        ok "HexStrike started on port $HEXSTRIKE_PORT"
    else
        warn "HexStrike slow to start (check $LOG_DIR/hexstrike.log)"
    fi
}

start_kali_mcp() {
    info "Checking Kali MCP server on port $KALI_MCP_PORT..."
    if is_port_open "$KALI_MCP_PORT"; then
        ok "Kali MCP server already running"
        return 0
    fi

    local kali_script="$MCP_DIR/MCP-Kali-Server/mcp_server.py"
    if [ ! -f "$kali_script" ]; then
        warn "Kali MCP server not found at $kali_script -- skipping"
        return 0
    fi

    info "Starting Kali MCP server..."
    python3 "$kali_script" --port "$KALI_MCP_PORT" \
        > "$LOG_DIR/kali_mcp.log" 2>&1 &
    disown

    if wait_for_port "$KALI_MCP_PORT" "Kali MCP" 10; then
        ok "Kali MCP server started on port $KALI_MCP_PORT"
    else
        warn "Kali MCP slow to start (check $LOG_DIR/kali_mcp.log)"
    fi
}

warmup_model() {
    local model
    # Read model from config.py
    model=$(python3 -c "
import sys
sys.path.insert(0, '$AI_DIR')
from config import OLLAMA_MODEL
print(OLLAMA_MODEL)
" 2>/dev/null || echo "qwen3:8b")

    info "Warming up model '$model' (pre-loading into GPU memory)..."

    local start_time=$(date +%s)
    local response
    response=$(curl -s -X POST "$OLLAMA_URL/api/chat" \
        -H "Content-Type: application/json" \
        -d "{
            \"model\": \"$model\",
            \"messages\": [{\"role\": \"user\", \"content\": \"Reply OK\"}],
            \"stream\": false,
            \"keep_alive\": \"24h\",
            \"options\": {\"num_ctx\": 512, \"num_predict\": 5}
        }" 2>/dev/null)

    local end_time=$(date +%s)
    local elapsed=$((end_time - start_time))

    if echo "$response" | grep -q '"content"'; then
        ok "Model warm -- loaded in ${elapsed}s (first task will be faster now)"
    else
        warn "Model warmup may have failed (${elapsed}s). First task might be slow."
    fi
}

# ===========================================================================
# MAIN
# ===========================================================================

# Handle --stop flag
if [ "${1:-}" = "--stop" ]; then
    stop_services
fi

echo ""
echo "=========================================="
echo "  PENTEST AGENT -- SERVICE LAUNCHER"
echo "=========================================="
echo ""

# Activate virtual environment
if [ -d "$VENV_DIR" ]; then
    info "Activating virtual environment..."
    source "$VENV_DIR/bin/activate"
    ok "venv activated: $(which python3)"
else
    warn "No venv found at $VENV_DIR -- using system Python"
fi

# Start services
start_ollama
start_msfrpcd
start_hexstrike
start_kali_mcp

echo ""
echo "=========================================="
echo "  SERVICE STATUS"
echo "=========================================="

# Status summary
for svc_port in "Ollama:11434" "msfrpcd:$MSF_PORT" "HexStrike:$HEXSTRIKE_PORT" "Kali MCP:$KALI_MCP_PORT"; do
    name="${svc_port%%:*}"
    port="${svc_port##*:}"
    if is_port_open "$port"; then
        ok "$name running on port $port"
    else
        warn "$name NOT running on port $port"
    fi
done

echo ""

# Warmup model (loads it into GPU memory)
warmup_model

echo ""

# Launch agent unless --no-agent flag
if [ "${1:-}" = "--no-agent" ]; then
    ok "Services started. Run 'python3 $AI_DIR/main.py' when ready."
else
    info "Launching pentest agent..."
    echo ""
    cd "$AI_DIR"
    exec python3 main.py
fi
