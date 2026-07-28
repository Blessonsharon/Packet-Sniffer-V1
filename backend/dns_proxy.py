"""
Module 4: Pi-hole-style DNS Proxy
Runs a local DNS server (UDP 53). When other devices use your IP as DNS,
all their queries are logged and optionally blocked.
Requires Administrator privileges to bind port 53.
"""

import os
import socket
import struct
import threading
import time
from collections import deque
from typing import Dict, List, Optional, Any, Set

UPSTREAM_DNS = ("8.8.8.8", 53)


# ── Minimal DNS packet parser ──────────────────────────────────────────────────
def _parse_qname(data: bytes, offset: int):
    labels, visited = [], set()
    while offset < len(data):
        if offset in visited:
            break
        visited.add(offset)
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:          # pointer
            ptr = ((length & 0x3F) << 8) | data[offset + 1]
            name, _ = _parse_qname(data, ptr)
            labels.append(name)
            offset += 2
            return ".".join(filter(None, labels)), offset
        offset += 1
        labels.append(data[offset: offset + length].decode("utf-8", errors="ignore"))
        offset += length
    return ".".join(filter(None, labels)).lower(), offset


def parse_dns_query(data: bytes) -> Optional[str]:
    """Return the first question name from a DNS query packet, or None."""
    try:
        if len(data) < 12:
            return None
        flags = struct.unpack("!H", data[2:4])[0]
        if flags & 0x8000:          # response bit set — not a query
            return None
        qdcount = struct.unpack("!H", data[4:6])[0]
        if qdcount == 0:
            return None
        name, _ = _parse_qname(data, 12)
        return name or None
    except Exception:
        return None


def make_nxdomain(query_data: bytes) -> bytes:
    """Craft an NXDOMAIN response from a query."""
    resp = bytearray(query_data)
    resp[2] = 0x81   # QR=1, Opcode=0, AA=0, TC=0, RD=1
    resp[3] = 0x83   # RA=1, Z=0, RCODE=3 (NXDOMAIN)
    return bytes(resp)


# ── DNS Proxy ──────────────────────────────────────────────────────────────────
class DnsProxy:
    """
    Lightweight DNS proxy with per-domain blocking and query logging.

    Usage:
        proxy = DnsProxy()
        ok = proxy.start()   # returns False if port 53 is in use / no admin
        proxy.load_blocklist_file("data/blocklists/ads.txt")
        proxy.add_domain("tiktok.com")
        log = proxy.get_log()
        proxy.stop()
    """

    def __init__(self, listen_ip: str = "0.0.0.0", listen_port: int = 53,
                 upstream: tuple = UPSTREAM_DNS):
        self.listen_ip = listen_ip
        self.listen_port = listen_port
        self.upstream = upstream

        self._lock = threading.Lock()
        self._blocklist: Set[str] = set()
        self._log: deque = deque(maxlen=10000)
        self._blocked_count  = 0
        self._allowed_count  = 0
        self._running = False
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._start_error: str = ""

    # ── Blocklist management ───────────────────────────────────────────────────
    def add_domain(self, domain: str):
        domain = domain.strip().lower().lstrip("*.")
        if domain:
            with self._lock:
                self._blocklist.add(domain)

    def remove_domain(self, domain: str):
        domain = domain.strip().lower().lstrip("*.")
        with self._lock:
            self._blocklist.discard(domain)

    def load_blocklist_file(self, filepath: str) -> int:
        count = 0
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    domain = line.split()[0].lstrip("*.")
                    self.add_domain(domain)
                    count += 1
        except Exception:
            pass
        return count

    def _is_blocked(self, domain: str) -> bool:
        domain = domain.lower().rstrip(".")
        with self._lock:
            if domain in self._blocklist:
                return True
            parts = domain.split(".")
            for i in range(1, len(parts)):
                if ".".join(parts[i:]) in self._blocklist:
                    return True
        return False

    def get_blocklist_size(self) -> int:
        with self._lock:
            return len(self._blocklist)

    # ── Logging ────────────────────────────────────────────────────────────────
    def _log_query(self, src_ip: str, domain: str, blocked: bool):
        with self._lock:
            self._log.appendleft({
                "timestamp": time.time(),
                "src_ip":    src_ip,
                "domain":    domain,
                "blocked":   blocked,
            })
            if blocked:
                self._blocked_count += 1
            else:
                self._allowed_count += 1

    def get_log(self, n: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._log)[:n]

    def get_stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "blocked":        self._blocked_count,
                "allowed":        self._allowed_count,
                "total":          self._blocked_count + self._allowed_count,
                "blocklist_size": len(self._blocklist),
            }

    # ── Server ─────────────────────────────────────────────────────────────────
    def start(self) -> bool:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self._sock.bind((self.listen_ip, self.listen_port))
            self._sock.settimeout(1.0)
        except PermissionError:
            self._start_error = "Permission denied — run as Administrator to bind port 53"
            return False
        except OSError as e:
            self._start_error = str(e)
            return False

        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._running = False
        try:
            self._sock.close()
        except Exception:
            pass

    def _forward(self, data: bytes) -> Optional[bytes]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            s.sendto(data, self.upstream)
            resp, _ = s.recvfrom(4096)
            s.close()
            return resp
        except Exception:
            return None

    def _serve(self):
        while self._running:
            try:
                data, addr = self._sock.recvfrom(4096)
                src_ip = addr[0]
                domain = parse_dns_query(data)

                if domain:
                    if self._is_blocked(domain):
                        self._sock.sendto(make_nxdomain(data), addr)
                        self._log_query(src_ip, domain, blocked=True)
                    else:
                        resp = self._forward(data)
                        if resp:
                            self._sock.sendto(resp, addr)
                        self._log_query(src_ip, domain, blocked=False)
                else:
                    resp = self._forward(data)
                    if resp:
                        self._sock.sendto(resp, addr)
            except socket.timeout:
                continue
            except Exception:
                if self._running:
                    continue

    @property
    def running(self) -> bool:
        return self._running

    @property
    def start_error(self) -> str:
        return self._start_error
