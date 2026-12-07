#!/usr/bin/env bash
set -euo pipefail

PUBLIC_IP="${1:-192.0.2.10}"
PORT="${SHADOWRUN_DIRECTORY_PORT:-3075}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

cd "$SCRIPT_DIR"
exec python3 directory_server.py \
  --bind 0.0.0.0 \
  --port "$PORT" \
  --public-ip "$PUBLIC_IP" \
  "$@"
