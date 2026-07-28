"""
Module 5: Parental Controls / Domain Blocker
Schedule-based per-device rules layered on top of the DNS Proxy.
Requires dns_proxy.py (Module 4) to be running.
"""

import json
import os
import threading
import time
from datetime import datetime, time as dtime
from typing import Dict, List, Optional, Any

BASE_DIR       = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BLOCKLISTS_DIR = os.path.join(BASE_DIR, "data", "blocklists")
RULES_FILE     = os.path.join(BASE_DIR, "data", "rules.json")

CATEGORIES = {
    "adult":        "adult.txt",
    "gambling":     "gambling.txt",
    "social_media": "social_media.txt",
    "gaming":       "gaming.txt",
    "streaming":    "streaming.txt",
    "ads":          "ads.txt",
}

CATEGORY_LABELS = {
    "adult":        "🔞 Adult Content",
    "gambling":     "🎰 Gambling",
    "social_media": "📱 Social Media",
    "gaming":       "🎮 Gaming",
    "streaming":    "🎬 Streaming",
    "ads":          "🚫 Ads & Trackers",
}

DAYS_SHORT = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


# ── Rule ──────────────────────────────────────────────────────────────────────
class Rule:
    def __init__(self, device_ip: str = "*", category: str = "adult",
                 start_time: str = "22:00", end_time: str = "07:00",
                 days: Optional[List[int]] = None, label: str = ""):
        self.device_ip  = device_ip          # "*" = all devices
        self.category   = category
        self.start_time = dtime.fromisoformat(start_time)
        self.end_time   = dtime.fromisoformat(end_time)
        self.days       = days if days is not None else list(range(7))
        self.label      = label or f"{category} block"
        self.enabled    = True

    def is_active(self) -> bool:
        if not self.enabled:
            return False
        now   = datetime.now()
        cur_t = now.time().replace(second=0, microsecond=0)
        cur_d = now.weekday()
        if cur_d not in self.days:
            return False
        st, et = self.start_time, self.end_time
        if st <= et:
            return st <= cur_t <= et
        # Overnight span (e.g. 22:00 -> 07:00)
        return cur_t >= st or cur_t <= et

    def applies_to(self, device_ip: str) -> bool:
        return self.device_ip == "*" or self.device_ip == device_ip

    def to_dict(self) -> Dict:
        return {
            "device_ip":  self.device_ip,
            "category":   self.category,
            "start_time": self.start_time.strftime("%H:%M"),
            "end_time":   self.end_time.strftime("%H:%M"),
            "days":       self.days,
            "label":      self.label,
            "enabled":    self.enabled,
        }

    @classmethod
    def from_dict(cls, d: Dict) -> "Rule":
        r = cls(
            device_ip  = d.get("device_ip", "*"),
            category   = d.get("category", "adult"),
            start_time = d.get("start_time", "22:00"),
            end_time   = d.get("end_time", "07:00"),
            days       = d.get("days", list(range(7))),
            label      = d.get("label", ""),
        )
        r.enabled = d.get("enabled", True)
        return r

    def days_str(self) -> str:
        if self.days == list(range(7)):
            return "Every day"
        if self.days == list(range(5)):
            return "Weekdays"
        if self.days == [5, 6]:
            return "Weekends"
        return ", ".join(DAYS_SHORT[d] for d in self.days)


# ── Parental Controller ────────────────────────────────────────────────────────
class ParentalController:
    def __init__(self, dns_proxy=None):
        self._dns_proxy = dns_proxy
        self._lock = threading.Lock()
        self._rules: List[Rule] = []
        self._category_domains: Dict[str, set] = {c: set() for c in CATEGORIES}

        os.makedirs(BLOCKLISTS_DIR, exist_ok=True)
        self._load_blocklists()
        self._load_rules()

        # Enforce rules every 60 s
        t = threading.Thread(target=self._enforce_loop, daemon=True)
        t.start()

    # ── Blocklist loading ──────────────────────────────────────────────────────
    def _load_blocklists(self):
        for cat, fname in CATEGORIES.items():
            path = os.path.join(BLOCKLISTS_DIR, fname)
            if os.path.exists(path):
                domains: set = set()
                with open(path, "r", errors="ignore") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#"):
                            d = line.split()[0].lower().lstrip("*.")
                            if d:
                                domains.add(d)
                self._category_domains[cat] = domains

    def get_category_sizes(self) -> Dict[str, int]:
        with self._lock:
            return {c: len(d) for c, d in self._category_domains.items()}

    # ── Rule management ────────────────────────────────────────────────────────
    def _load_rules(self):
        if os.path.exists(RULES_FILE):
            try:
                with open(RULES_FILE, "r") as f:
                    data = json.load(f)
                self._rules = [Rule.from_dict(r) for r in data]
            except Exception:
                self._rules = []

    def _save_rules(self):
        os.makedirs(os.path.dirname(RULES_FILE), exist_ok=True)
        with open(RULES_FILE, "w") as f:
            json.dump([r.to_dict() for r in self._rules], f, indent=2)

    def add_rule(self, device_ip: str = "*", category: str = "adult",
                 start_time: str = "22:00", end_time: str = "07:00",
                 days: Optional[List[int]] = None, label: str = "") -> Rule:
        rule = Rule(device_ip, category, start_time, end_time, days, label)
        with self._lock:
            self._rules.append(rule)
        self._save_rules()
        self._apply_rules()
        return rule

    def remove_rule(self, idx: int):
        with self._lock:
            if 0 <= idx < len(self._rules):
                self._rules.pop(idx)
        self._save_rules()
        self._apply_rules()

    def toggle_rule(self, idx: int):
        with self._lock:
            if 0 <= idx < len(self._rules):
                self._rules[idx].enabled = not self._rules[idx].enabled
        self._save_rules()
        self._apply_rules()

    def get_rules(self) -> List[Rule]:
        with self._lock:
            return list(self._rules)

    # ── Rule enforcement ───────────────────────────────────────────────────────
    def is_blocked(self, domain: str, device_ip: str = "*") -> bool:
        domain = domain.lower().rstrip(".")
        with self._lock:
            for rule in self._rules:
                if not rule.is_active() or not rule.applies_to(device_ip):
                    continue
                doms = self._category_domains.get(rule.category, set())
                if domain in doms:
                    return True
                parts = domain.split(".")
                for i in range(1, len(parts)):
                    if ".".join(parts[i:]) in doms:
                        return True
        return False

    def _apply_rules(self):
        if not self._dns_proxy:
            return
        # Collect all currently-active blocked domains and push to proxy
        active: set = set()
        with self._lock:
            for rule in self._rules:
                if rule.is_active():
                    active.update(self._category_domains.get(rule.category, set()))
        for domain in active:
            self._dns_proxy.add_domain(domain)

    def _enforce_loop(self):
        while True:
            self._apply_rules()
            time.sleep(60)
