#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SERVER_PY="$SCRIPT_DIR/straiker_defend_mcp.py"
STRAIKER_ENV_DEFAULT="${STRAIKER_ENV:-stage}"

# Pick the best available Python >= 3.10 (zero external dependencies required for stdio JSON-RPC)
PYTHON_BIN=""
for candidate in python3 /opt/homebrew/bin/python3 /usr/local/bin/python3 /usr/bin/python3; do
  if command -v "$candidate" >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v "$candidate")"
    break
  fi
done

if [[ -z "$PYTHON_BIN" ]]; then
  echo "Error: python3 (>= 3.10) is required." >&2
  exit 1
fi

echo "==> Using Python: $PYTHON_BIN ($("$PYTHON_BIN" --version 2>&1))"
echo "==> Server path : $SERVER_PY"
echo "==> Default env : $STRAIKER_ENV_DEFAULT"

# 1. Register in Claude Code (User global scope `-s user`)
if command -v claude >/dev/null 2>&1; then
  echo "==> Registering 'straiker-defend' in Claude Code (user scope)..."
  claude mcp remove straiker-defend -s user >/dev/null 2>&1 || true
  claude mcp add -s user straiker-defend \
    -e "STRAIKER_ENV=$STRAIKER_ENV_DEFAULT" \
    -- "$PYTHON_BIN" "$SERVER_PY"
  echo "    [OK] Added to Claude Code (`claude mcp list`)"
else
  echo "    [INFO] 'claude' CLI not found on PATH; skipping `claude mcp add`."
fi

# 2. Register in Cursor (`~/.cursor/mcp.json`)
CURSOR_MCP_JSON="$HOME/.cursor/mcp.json"
mkdir -p "$(dirname "$CURSOR_MCP_JSON")"
"$PYTHON_BIN" - "$CURSOR_MCP_JSON" "$PYTHON_BIN" "$SERVER_PY" "$STRAIKER_ENV_DEFAULT" <<'PY'
import json, pathlib, sys

cfg_path = pathlib.Path(sys.argv[1])
py_bin, server_py, env_name = sys.argv[2], sys.argv[3], sys.argv[4]
data = {}
if cfg_path.exists():
    try:
        data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        data = {}
servers = data.setdefault("mcpServers", {})
servers["straiker-defend"] = {
    "command": py_bin,
    "args": [server_py],
    "env": {
        "STRAIKER_ENV": env_name,
    },
}
cfg_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
print(f"    [OK] Updated {cfg_path}")
PY

echo ""
echo "==> Straiker Defend MCP installed!"
echo "    To sign in via browser OAuth 2.1 + PKCE (saved in macOS Keychain):"
echo "      $PYTHON_BIN \"$SERVER_PY\" --login --env $STRAIKER_ENV_DEFAULT"
echo "    Or inside Claude Code / Cursor, ask:"
echo "      \"Call defend_login to sign in to Straiker Defend stage\""
