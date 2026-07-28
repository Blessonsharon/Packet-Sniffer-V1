"""
Module 3: Router Integration
Auto-detects your gateway and enriches device list with hostnames.
Uses ARP table (always works, no credentials needed) plus optional
router API calls for bandwidth stats.
"""

import re
import socket
import subprocess
import threading
import time
from typing import Dict, List, Optional, Any


def get_default_gateway() -> Optional[str]:
    """Parse ipconfig output to find the default gateway."""
    try:
        out = subprocess.check_output(["ipconfig"], text=True, timeout=5)
        for line in out.splitlines():
            if "Default Gateway" in line:
                m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                if m:
                    return m.group(1)
    except Exception:
        pass
    return None


def resolve_hostname(ip: str, timeout: float = 0.4) -> str:
    """Reverse DNS lookup with a short timeout."""
    try:
        socket.setdefaulttimeout(timeout)
        name = socket.gethostbyaddr(ip)[0]
        socket.setdefaulttimeout(None)
        return name
    except Exception:
        socket.setdefaulttimeout(None)
        return ""


def get_arp_table() -> List[Dict[str, str]]:
    """Return the system ARP cache: [{ip, mac, type}]."""
    rows = []
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, timeout=5)
        for line in out.splitlines():
            m = re.search(
                r"(\d{1,3}(?:\.\d{1,3}){3})\s+([\w-]{2}(?:[:-][\w-]{2}){5})\s+(\w+)",
                line,
            )
            if m:
                ip, mac, arp_type = m.groups()
                rows.append({"ip": ip, "mac": mac.lower(), "type": arp_type.lower()})
    except Exception:
        pass
    return rows


class RouterClient:
    """
    Provides enriched device info by combining:
      - ARP table  (always available, no credentials)
      - Reverse DNS lookups
      - Optional router HTTP API (TP-Link / ASUS / generic)
    """

    def __init__(self):
        self.gateway: str = get_default_gateway() or "Unknown"
        self._lock = threading.Lock()
        self._devices: List[Dict[str, Any]] = []
        self._router_type = "unknown"
        self._router_reachable = False
        self._last_refresh: float = 0.0

        # Start background refresh every 30 s
        t = threading.Thread(target=self._bg_loop, daemon=True)
        t.start()

    # ------------------------------------------------------------------
    def _detect_router(self) -> str:
        if self.gateway == "Unknown":
            return "none"
        import urllib.request
        try:
            req = urllib.request.Request(
                f"http://{self.gateway}/",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            resp = urllib.request.urlopen(req, timeout=3)
            html = resp.read(4096).decode("utf-8", errors="ignore").lower()
            for brand in ("tp-link", "tplink", "asus", "netgear", "dd-wrt",
                          "openwrt", "luci", "linksys", "mikrotik"):
                if brand in html:
                    self._router_reachable = True
                    return brand.replace("-", "")
            self._router_reachable = True
            return "generic"
        except Exception:
            self._router_reachable = False
            return "none"

    def _refresh(self):
        arp_rows = get_arp_table()
        enriched = []
        for row in arp_rows:
            if row["type"] != "dynamic":
                continue
            ip  = row["ip"]
            mac = row["mac"]
            hostname = resolve_hostname(ip)
            enriched.append({
                "ip":       ip,
                "mac":      mac,
                "hostname": hostname or ip,
                "source":   "arp",
            })
        with self._lock:
            self._devices = enriched
            self._last_refresh = time.time()

    def _bg_loop(self):
        # Detect router type once
        self._router_type = self._detect_router()
        while True:
            self._refresh()
            time.sleep(30)

    # ------------------------------------------------------------------
    def get_devices(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._devices)

    def get_hostname(self, ip: str) -> str:
        with self._lock:
            for d in self._devices:
                if d["ip"] == ip:
                    return d.get("hostname", ip)
        return ip

    @property
    def router_type(self) -> str:
        return self._router_type

    @property
    def reachable(self) -> bool:
        return self._router_reachable

    @property
    def device_count(self) -> int:
        with self._lock:
            return len(self._devices)
