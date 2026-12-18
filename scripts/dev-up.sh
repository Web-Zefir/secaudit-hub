#!/usr/bin/env bash
# Detached local stack (survives terminal close). Logs: /tmp/secaudit-*.log
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

free_port() {
  local port="$1"
  local pids
  pids="$(lsof -tiTCP:"$port" -sTCP:LISTEN 2>/dev/null || true)"
  if [[ -n "$pids" ]]; then
    # shellcheck disable=SC2086
    kill $pids 2>/dev/null || true
    sleep 0.3
  fi
}

free_port 8080
free_port 5173

cd "$ROOT/backend"
go build -o /tmp/secaudit-server ./cmd/server

: >/tmp/secaudit-api.log
: >/tmp/secaudit-vite.log

ROOT="$ROOT" python3 - <<'PY'
import os, subprocess, time, urllib.request

root = os.environ["ROOT"]
api = subprocess.Popen(
    ["/tmp/secaudit-server"],
    stdout=open("/tmp/secaudit-api.log", "a"),
    stderr=subprocess.STDOUT,
    stdin=subprocess.DEVNULL,
    start_new_session=True,
)
vite = subprocess.Popen(
    ["npm", "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173"],
    cwd=os.path.join(root, "frontend"),
    stdout=open("/tmp/secaudit-vite.log", "a"),
    stderr=subprocess.STDOUT,
    stdin=subprocess.DEVNULL,
    start_new_session=True,
)
open("/tmp/secaudit-api.pid", "w").write(str(api.pid))
open("/tmp/secaudit-vite.pid", "w").write(str(vite.pid))

def code(url: str) -> int:
    try:
        with urllib.request.urlopen(url, timeout=1) as r:
            return int(r.status)
    except Exception as e:
        return int(getattr(e, "code", 0) or 0)

for _ in range(40):
    a, v = code("http://127.0.0.1:8080/api/auth/me"), code("http://127.0.0.1:5173/")
    if a and v:
        print(f"ready api={a} vite={v} (pids {api.pid}/{vite.pid})")
        break
    time.sleep(0.25)
else:
    raise SystemExit("servers did not become ready; see /tmp/secaudit-api.log and /tmp/secaudit-vite.log")
PY
