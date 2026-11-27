#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt
mkdir -p "$HOME/.config/systemd/user"
chmod 700 data 2>/dev/null || mkdir -m 700 data

sed "s|%h/spam_shield_guard|$ROOT|g" installer/spam-shield.service > "$HOME/.config/systemd/user/spam-shield.service"
systemctl --user daemon-reload
systemctl --user enable --now spam-shield.service

printf '\nSpam Shield Guard installed for this Linux user.\n'
printf 'Dashboard: http://127.0.0.1:8765/\n'
printf 'Status: systemctl --user status spam-shield.service\n'
printf 'API token: %s/data/.api-token\n' "$ROOT"
