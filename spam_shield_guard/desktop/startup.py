from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path


TASK_NAME = "SpamShieldGuardUserTray"
SCRIPT = Path(__file__).with_name("tray.py").resolve()


def main():
    parser = argparse.ArgumentParser(description="Manage Spam Shield Guard's per-user login startup task.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--install", action="store_true", help="Start the tray app after this Windows user logs in")
    group.add_argument("--remove", action="store_true", help="Remove the logon task")
    args = parser.parse_args()
    if sys.platform != "win32":
        parser.error("The Task Scheduler integration is available on Windows only.")
    if args.install:
        command = ["schtasks", "/Create", "/TN", TASK_NAME, "/SC", "ONLOGON", "/TR",
                   f'"{sys.executable}" "{SCRIPT}"', "/F"]
    else:
        command = ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"]
    result = subprocess.run(command, check=False)
    raise SystemExit(result.returncode)


if __name__ == "__main__":
    main()