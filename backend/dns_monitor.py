"""
Module 1: DNS Monitor
Passively extracts queried domain names from captured DNS packets.
Works with no extra setup - DNS queries are unencrypted (UDP port 53).
"""

import threading
import time
from collections import deque
from typing import Dict, List, Any, Optional

DNS_QTYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA",
    12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
    33: "SRV", 65: "HTTPS", 255: "ANY",
}


class DnsMonitor:
    """Processes captured packets and maintains a per-device DNS query log."""

    def __init__(self, max_feed: int = 2000):
        self._lock = threading.Lock()
        # Global feed (newest first)
        self._feed: deque = deque(maxlen=max_feed)
        # Per-device domain lists  {ip -> deque of domain strings}
        self._device_domains: Dict[str, deque] = {}
        self._total_queries = 0

    # ------------------------------------------------------------------
    def process_packet(self, packet_info: Dict[str, Any]) -> None:
        """Call this from the sniffer callback for every captured packet."""
        domain = packet_info.get("dns_query")
        if not domain:
            return

        src_ip = packet_info.get("src_ip", "N/A")
        qtype  = packet_info.get("dns_qtype", 1)
        qtype_name = DNS_QTYPE_NAMES.get(qtype, f"T{qtype}")

        entry = {
            "timestamp": packet_info.get("timestamp", time.time()),
            "src_ip":    src_ip,
            "domain":    domain,
            "qtype":     qtype_name,
        }

        with self._lock:
            self._feed.appendleft(entry)
            self._total_queries += 1
            if src_ip not in self._device_domains:
                self._device_domains[src_ip] = deque(maxlen=500)
            dq = self._device_domains[src_ip]
            # Deduplicate consecutive identical queries
            if not dq or dq[0] != domain:
                dq.appendleft(domain)

    # ------------------------------------------------------------------
    def get_feed(self, n: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._feed)[:n]

    def get_device_domains(self, ip: str, n: int = 50) -> List[str]:
        with self._lock:
            return list(self._device_domains.get(ip, []))[:n]

    def get_all_ips(self) -> List[str]:
        with self._lock:
            return list(self._device_domains.keys())

    @property
    def total_queries(self) -> int:
        with self._lock:
            return self._total_queries

    def clear(self) -> None:
        with self._lock:
            self._feed.clear()
            self._device_domains.clear()
            self._total_queries = 0
