#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
DEST="${1:-$HOME/spam-shield-backups}"
mkdir -p "$DEST"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
"$ROOT/.venv/bin/python" - "$ROOT/data/shield.sqlite3" "$DEST/shield-$STAMP.sqlite3" <<'PY'
import sys
from backend.database.store import Store
print(Store(sys.argv[1]).backup(sys.argv[2]))
PY
chmod 600 "$DEST/shield-$STAMP.sqlite3"
printf '%s\n' "$DEST/shield-$STAMP.sqlite3"
