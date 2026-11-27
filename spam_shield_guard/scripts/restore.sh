#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -ne 1 || ! -f "$1" ]]; then
  echo "Usage: scripts/restore.sh /path/to/shield-backup.sqlite3" >&2
  exit 2
fi
DB="$ROOT/data/shield.sqlite3"
cp -p "$DB" "$DB.pre-restore-$(date -u +%Y%m%dT%H%M%SZ)" 2>/dev/null || true
cp -p "$1" "$DB"
chmod 600 "$DB"
printf 'Restored %s\nRestart: systemctl --user restart spam-shield.service\n' "$DB"
