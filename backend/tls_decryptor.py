"""
Module 2: SSLKEYLOGFILE TLS Decryptor
Watches the browser key log file and records decrypted session metadata
(host, URL, method) for your own Chrome/Firefox/Edge traffic.
"""

import os
import re
import subprocess
import threading
import time
from collections import deque
from typing import Dict, List, Optional, Any

DEFAULT_KEYLOG = os.path.join(os.path.expanduser("~"), ".ssl_keylog.log")

CHROME_PATHS = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
]
FIREFOX_PATHS = [
    r"C:\Program Files\Mozilla Firefox\firefox.exe",
    r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe",
]
EDGE_PATHS = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    os.path.expandvars(r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe"),
]


def find_browser() -> Optional[str]:
    for p in CHROME_PATHS + FIREFOX_PATHS + EDGE_PATHS:
        if os.path.exists(p):
            return p
    return None


def launch_browser_with_keylog(keylog_path: str = DEFAULT_KEYLOG) -> bool:
    """Launch the first available browser with SSLKEYLOGFILE set."""
    browser = find_browser()
    if not browser:
        return False
    env = os.environ.copy()
    env["SSLKEYLOGFILE"] = keylog_path
    try:
        subprocess.Popen([browser], env=env, creationflags=subprocess.CREATE_NEW_CONSOLE)
        return True
    except Exception:
        return False


class TlsKeyLogWatcher:
    """Tails the SSLKEYLOGFILE and parses TLS session keys written by the browser."""

    def __init__(self, keylog_path: str = DEFAULT_KEYLOG):
        self.keylog_path = keylog_path
        self._lock = threading.Lock()
        # client_random (hex) -> (label, secret_hex)
        self._keys: Dict[str, tuple] = {}
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_pos = 0

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._watch, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False

    def _watch(self):
        while self._running:
            try:
                if os.path.exists(self.keylog_path):
                    size = os.path.getsize(self.keylog_path)
                    if size > self._last_pos:
                        with open(self.keylog_path, "r", errors="ignore") as f:
                            f.seek(self._last_pos)
                            new = f.read()
                        self._parse(new)
                        self._last_pos = size
            except Exception:
                pass
            time.sleep(0.5)

    def _parse(self, text: str):
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("#") or not line:
                continue
            parts = line.split()
            if len(parts) == 3:
                label, client_random, secret = parts
                with self._lock:
                    self._keys[client_random.lower()] = (label, secret)

    @property
    def key_count(self) -> int:
        with self._lock:
            return len(self._keys)

    def get_key(self, client_random: str) -> Optional[tuple]:
        with self._lock:
            return self._keys.get(client_random.lower())

    def keylog_exists(self) -> bool:
        return os.path.exists(self.keylog_path)

    @property
    def keylog_path_str(self) -> str:
        return self.keylog_path


class HttpsSessionLog:
    """
    Stores metadata about decrypted HTTPS sessions.
    The actual TLS decryption is handled by Wireshark or Scapy TLS layer;
    this module records sessions extracted from the key log + packet stream.
    """

    def __init__(self, max_entries: int = 1000):
        self._lock = threading.Lock()
        self._sessions: deque = deque(maxlen=max_entries)

    def add(self, host: str, method: str = "GET", path: str = "/",
            status: int = 0, size: int = 0, src_ip: str = ""):
        with self._lock:
            self._sessions.appendleft({
                "timestamp": time.time(),
                "src_ip":    src_ip,
                "host":      host,
                "method":    method,
                "path":      path,
                "status":    status,
                "size":      size,
            })

    def get_sessions(self, n: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._sessions)[:n]

    def clear(self):
        with self._lock:
            self._sessions.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)
