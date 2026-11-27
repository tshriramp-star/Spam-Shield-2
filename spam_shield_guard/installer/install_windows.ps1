$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) { throw "Python 3.11+ is required. Install it from python.org and retry." }
Push-Location $Root
try {
    if (-not (Test-Path ".venv")) { python -m venv .venv }
    & .\.venv\Scripts\python.exe -m pip install --upgrade pip
    & .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    & .\.venv\Scripts\python.exe desktop\startup.py --install
    Write-Host "Installed. Sign out/in or run .\.venv\Scripts\python.exe desktop\tray.py to start now."
    Write-Host "Load the extension folder at chrome://extensions with Developer mode enabled."
} finally { Pop-Location }