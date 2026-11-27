from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pystray
import requests
from PIL import Image, ImageDraw


ROOT = Path(__file__).resolve().parents[1]
API = "http://127.0.0.1:8765"
TOKEN_FILE = ROOT / "data" / ".api-token"


class ServiceSupervisor:
    def __init__(self, command: list[str] | None = None, restart_delay: float = 3.0):
        self.command = command or [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1", "--port", "8765", "--no-access-log"]
        self.restart_delay = restart_delay
        self.process: subprocess.Popen | None = None
        self.stopping = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stopping.clear()
        self.thread = threading.Thread(target=self._watch, name="spam-shield-watchdog", daemon=True)
        self.thread.start()

    def _watch(self):
        while not self.stopping.is_set():
            self.check_once()
            self.stopping.wait(self.restart_delay)

    def check_once(self):
        if self.process is None or self.process.poll() is not None:
            self.process = subprocess.Popen(self.command, cwd=ROOT, stdin=subprocess.DEVNULL,
                                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def stop(self):
        self.stopping.set()
        process = self.process
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=5)
        self.process = None


class TrayApplication:
    def __init__(self):
        self.supervisor = ServiceSupervisor()
        self.icon = pystray.Icon("SpamShieldGuard", self._image(), "Spam Shield Guard", menu=pystray.Menu(
            pystray.MenuItem("Start service", self.start_service),
            pystray.MenuItem("Stop service", self.stop_service),
            pystray.MenuItem("Pause protection", self.pause_protection),
            pystray.MenuItem("Resume protection", self.resume_protection),
            pystray.MenuItem("Open dashboard", self.open_dashboard),
            pystray.MenuItem("Open notification settings", self.notification_settings),
            pystray.MenuItem("Quit", self.quit),
        ))

    @staticmethod
    def _image():
        image = Image.new("RGBA", (64, 64), (12, 25, 42, 255))
        draw = ImageDraw.Draw(image)
        draw.rounded_rectangle((4, 4, 60, 60), radius=13, fill=(31, 131, 224, 255))
        draw.polygon([(32, 12), (49, 18), (47, 37), (32, 52), (17, 37), (15, 18)], fill=(229, 244, 255, 255))
        draw.line((24, 31, 30, 37, 41, 25), fill=(20, 92, 161, 255), width=4)
        return image

    def start_service(self, *_):
        self.supervisor.start()

    def stop_service(self, *_):
        self.supervisor.stop()

    def _control(self, enabled: bool):
        try:
            token = TOKEN_FILE.read_text(encoding="utf-8").strip()
            requests.post(f"{API}/api/control", json={"enabled": enabled},
                          headers={"Authorization": f"Bearer {token}"}, timeout=3).raise_for_status()
        except (OSError, requests.RequestException):
            pass

    def pause_protection(self, *_):
        self._control(False)

    def resume_protection(self, *_):
        self._control(True)

    @staticmethod
    def open_dashboard(*_):
        import webbrowser
        webbrowser.open(f"{API}/")

    @staticmethod
    def notification_settings(*_):
        if sys.platform == "win32":
            os.startfile("ms-settings:notifications")

    def quit(self, *_):
        self.supervisor.stop()
        self.icon.stop()

    def run(self):
        self.supervisor.start()
        self.icon.run()


if __name__ == "__main__":
    TrayApplication().run()