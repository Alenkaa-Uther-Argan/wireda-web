#!/usr/bin/env python3
"""
MODUL 1: Web & REST API Brute-Force IDS & IPS (100% Standalone / Mandiri - Hardened V2)
---------------------------------------------------------------------------------------
Mendukung:
1. Real-time Log Tailer (Nginx/Apache Combined Log & JSON Auth Log, tahan logrotate inode & partial line).
2. Real-time HTTP Reverse-Proxy Auth Guard (Anti-SSRF, Anti-XFF-Spoof, No-Redirect 302 passthrough,
   Tarpit terbatas, & HTTP 429 Active Block).
3. Penulisan atomik daftar blokir Nginx (`deny <ip>;`) & opsional blokir Firewall OS (iptables/ip6tables/netsh)
   dengan Exponential Backoff TTL serta Auto-Unban.
"""

from __future__ import annotations

import argparse
from collections import OrderedDict
from dataclasses import asdict, dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import posixpath
import re
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Dict, Iterable, List, Optional, Set, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request


# =====================================================================
# Konstanta Konfigurasi & Heuristik (Tanpa Magic Numbers)
# =====================================================================

DEFAULT_AUTH_PATHS: Tuple[str, ...] = (
    "/login",
    "/signin",
    "/auth",
    "/api/login",
    "/api/auth",
    "/api/v1/auth",
    "/oauth/token",
    "/wp-login.php",
    "/xmlrpc.php",
    "/admin/login",
)

# Hanya tool ofensif/scanner yang diberi bobot penalti (bukan SDK API sah seperti python-requests/curl)
OFFENSIVE_TOOL_SIGNATURES: Tuple[str, ...] = (
    "hydra",
    "medusa",
    "wfuzz",
    "ffuf",
    "gobuster",
    "patator",
    "burp",
    "sqlmap",
    "nikto",
    "dirbuster",
)

MAX_LOG_LINE_LENGTH = 8192
MAX_TRACKED_SET_ITEMS = 500
MAX_BACKOFF_SHIFT = 16
MAX_PROXY_BODY_BYTES = 1_048_576
MAX_PROXY_RESP_BYTES = 10_485_760
TARPIT_SCORE_RATIO = 0.60
MIN_IPS_BAN_RISK_SCORE = 70.0
COMPROMISE_FAST_RATIO = 0.80
COMPROMISE_SLOW_RATIO = 1.50
ROBOTIC_MIN_SAMPLES = 5
ROBOTIC_BURST_FLOOR_SEC = 0.05
ROBOTIC_MAX_CV = 0.15

_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

NGINX_COMBINED_REGEX = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<ident>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]*"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"'
    r'(?:\s+"(?P<xff>[^"]*)")?'
)

IPNetworkType = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


# =====================================================================
# Model Data
# =====================================================================

@dataclass
class WebAuthEvent:
    timestamp: float
    source_ip: str
    method: str
    path: str
    status_code: int
    username: str = ""
    user_exists: bool = True
    user_agent: str = ""

    @property
    def success(self) -> bool:
        return self.status_code in (200, 201, 204, 302)

    @property
    def is_auth_failure(self) -> bool:
        # Catatan: 429 sengaja tidak dimasukkan agar log rate-limit tidak memicu feedback loop
        return self.status_code in (400, 401, 403, 422)


@dataclass
class WebAlert:
    timestamp: float
    severity: str               # LOW, MEDIUM, HIGH, CRITICAL
    rule_name: str
    source_ip: str
    target_user: str
    path: str
    risk_score: float
    action_taken: str
    message: str
    metadata: dict = field(default_factory=dict)


@dataclass
class BanRecord:
    ip: str
    banned_at: float
    expires_at: float
    offenses: int
    reason: str
    os_firewall_applied: bool = False


@dataclass
class WebBruteForceConfig:
    mode: str = "ids"                       # "ids" atau "ips"
    fast_tau_seconds: float = 60.0
    slow_tau_seconds: float = 1800.0
    ip_fast_threshold: float = 5.0
    spray_distinct_users: int = 5
    enumeration_threshold: int = 5
    distributed_user_threshold: float = 8.0
    distributed_min_ips: int = 4
    base_ban_seconds: int = 300
    max_ban_seconds: int = 86400
    tarpit_delay_seconds: float = 2.0
    alert_cooldown_seconds: float = 15.0
    max_tracked_keys: int = 50_000
    auth_paths: Tuple[str, ...] = DEFAULT_AUTH_PATHS
    whitelist: List[str] = field(default_factory=lambda: ["127.0.0.0/8", "::1"])
    trusted_proxies: Set[str] = field(default_factory=set)
    alert_log_path: str = "alerts_web.jsonl"
    nginx_blocklist_path: str = ""
    enable_os_firewall: bool = False
    quiet: bool = False


# =====================================================================
# Fungsi Utilitas Keamanan & Normalisasi Input
# =====================================================================

def sanitize_display_text(val: str, max_len: int = 160) -> str:
    """Menetralisir ANSI escape sequences & karakter kontrol agar aman dicetak ke terminal admin."""
    cleaned = _CTRL_CHAR_RE.sub(lambda m: f"\\x{ord(m.group(0)):02x}", str(val))
    return cleaned[:max_len]


def canonicalize_ip(ip_str: str) -> Optional[str]:
    """
    Memvalidasi & mengkanonikalisasi IPv4/IPv6:
    - Menolak IPv6 Zone/Scope ID (`%`) untuk mencegah injeksi konfigurasi Nginx.
    - Mengonversi IPv4-mapped IPv6 (`::ffff:1.2.3.4`) menjadi IPv4 murni (`1.2.3.4`).
    - Mengembalikan representasi terkompresi baku (`2001:0db8::0001` -> `2001:db8::1`).
    """
    if not ip_str or "%" in ip_str:
        return None
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return addr.compressed
    except ValueError:
        return None


def is_valid_ip(ip_str: str) -> bool:
    return canonicalize_ip(ip_str) is not None


def _compile_networks(entries: Iterable[str]) -> List[IPNetworkType]:
    nets: List[IPNetworkType] = []
    for raw in entries:
        item = raw.strip()
        if not item or "%" in item:
            continue
        nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def _ip_in_networks(canonical_ip_str: str, nets: List[IPNetworkType]) -> bool:
    addr = ipaddress.ip_address(canonical_ip_str)
    return any(addr in net for net in nets)


def normalize_http_path(path: str) -> str:
    """Menormalisasi URL path (percent-decoding, penghapusan matrix parameter `;`, double-slash, & dot-segments)."""
    if path.startswith(("http://", "https://")):
        raw_path = urllib.parse.urlsplit(path).path or "/"
    else:
        raw_path = path.split("?", 1)[0].split("#", 1)[0] or "/"
    decoded = urllib.parse.unquote(urllib.parse.unquote(raw_path))
    collapsed = re.sub(r"/+", "/", decoded)
    stripped_matrix = "/".join(seg.split(";", 1)[0] for seg in collapsed.split("/"))
    norm = posixpath.normpath(stripped_matrix).lower()
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    if not norm.startswith("/"):
        norm = "/" + norm
    return norm


def is_auth_endpoint(path: str, auth_paths: Tuple[str, ...] = DEFAULT_AUTH_PATHS) -> bool:
    norm = normalize_http_path(path)
    return any(norm == p or norm.startswith(p + "/") for p in auth_paths)


def extract_safe_client_ip(
    direct_ip: str,
    xff_header: Optional[str],
    trusted_proxies: Optional[Iterable[str]] = None,
) -> Optional[str]:
    """
    Membaca X-Forwarded-For dari KANAN ke KIRI hanya jika direct_ip berada dalam trusted_proxies.
    Mengembalikan IP pertama dari kanan yang bukan bagian dari trusted_proxies.
    """
    canon_direct = canonicalize_ip(direct_ip)
    if not canon_direct:
        return None
    if not trusted_proxies or not xff_header:
        return canon_direct

    try:
        proxy_nets = _compile_networks(trusted_proxies)
    except ValueError:
        return canon_direct

    if not proxy_nets or not _ip_in_networks(canon_direct, proxy_nets):
        return canon_direct

    hops = [h.strip() for h in xff_header.split(",") if h.strip() and h.strip() != "-"]
    last_valid = canon_direct
    for raw_hop in reversed(hops):
        canon_hop = canonicalize_ip(raw_hop)
        if not canon_hop:
            # Fail-closed: hentikan pembacaan ke kiri bila menjumpai hop yang rusak/tidak valid
            return last_valid
        last_valid = canon_hop
        if not _ip_in_networks(canon_hop, proxy_nets):
            return canon_hop
    return last_valid


def _parse_flexible_timestamp(raw_ts: object) -> Optional[float]:
    if raw_ts is None or raw_ts == "":
        return time.time()
    if isinstance(raw_ts, (int, float)):
        val = float(raw_ts)
        return val if math.isfinite(val) else None
    text = str(raw_ts).strip()
    try:
        val = float(text)
        return val if math.isfinite(val) else None
    except ValueError:
        pass
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


# =====================================================================
# Parser Log Web & API
# =====================================================================

def parse_nginx_combined_log(
    line: str,
    trusted_proxies: Optional[Set[str]] = None,
    auth_paths: Tuple[str, ...] = DEFAULT_AUTH_PATHS,
) -> Optional[WebAuthEvent]:
    bounded = line[:MAX_LOG_LINE_LENGTH].strip()
    match = NGINX_COMBINED_REGEX.match(bounded)
    if not match:
        return None

    path = match.group("path")
    if not is_auth_endpoint(path, auth_paths):
        return None

    client_ip = extract_safe_client_ip(match.group("ip"), match.group("xff"), trusted_proxies)
    if not client_ip:
        return None

    try:
        ts = datetime.strptime(match.group("time"), "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        ts = time.time()

    ident = match.group("ident")
    username = "" if ident == "-" else ident
    if not username:
        qs = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
        for key in ("username", "user", "email", "login"):
            if key in qs and qs[key]:
                username = qs[key][0]
                break

    status = int(match.group("status"))
    return WebAuthEvent(
        timestamp=ts,
        source_ip=client_ip,
        method=match.group("method").upper(),
        path=path,
        status_code=status,
        username=username,
        user_exists=(status != 404),
        user_agent=match.group("ua"),
    )


def parse_json_auth_log(
    line: str,
    trusted_proxies: Optional[Set[str]] = None,
    auth_paths: Tuple[str, ...] = DEFAULT_AUTH_PATHS,
) -> Optional[WebAuthEvent]:
    bounded = line[:MAX_LOG_LINE_LENGTH].strip()
    if not bounded.startswith("{"):
        return None
    try:
        data = json.loads(bounded)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    path = str(data.get("path", "/login"))
    if not is_auth_endpoint(path, auth_paths):
        return None

    direct_ip = str(data.get("ip") or data.get("source_ip") or "")
    xff = data.get("xff") or data.get("x_forwarded_for")
    client_ip = extract_safe_client_ip(direct_ip, str(xff) if xff else None, trusted_proxies)
    if not client_ip:
        return None

    ts = _parse_flexible_timestamp(data.get("timestamp"))
    if ts is None:
        return None

    raw_status = data.get("status") if data.get("status") is not None else data.get("status_code", 401)
    try:
        status_code = int(raw_status)
    except (TypeError, ValueError):
        return None

    raw_exists = data.get("user_exists", True)
    if isinstance(raw_exists, str):
        user_exists = raw_exists.strip().lower() not in ("false", "0", "no")
    else:
        user_exists = bool(raw_exists)

    return WebAuthEvent(
        timestamp=ts,
        source_ip=client_ip,
        method=str(data.get("method", "POST")).upper(),
        path=path,
        status_code=status_code,
        username=str(data.get("username") or data.get("user") or ""),
        user_exists=user_exists,
        user_agent=str(data.get("user_agent") or ""),
    )


def parse_web_log_line(
    line: str,
    trusted_proxies: Optional[Set[str]] = None,
    auth_paths: Tuple[str, ...] = DEFAULT_AUTH_PATHS,
) -> Optional[WebAuthEvent]:
    if line.lstrip().startswith("{"):
        return parse_json_auth_log(line, trusted_proxies=trusted_proxies, auth_paths=auth_paths)
    return parse_nginx_combined_log(line, trusted_proxies=trusted_proxies, auth_paths=auth_paths)


# =====================================================================
# Penyimpanan State Terpisah untuk IP dan Username (Bounded LRU)
# =====================================================================

class _IPFailureState:
    __slots__ = (
        "fast_score",
        "slow_score",
        "last_ts",
        "intervals",
        "distinct_users",
        "nonexistent_users",
        "cooldowns",
    )

    def __init__(self, ts: float):
        self.fast_score: float = 0.0
        self.slow_score: float = 0.0
        self.last_ts: float = ts
        self.intervals: List[float] = []
        self.distinct_users: Dict[str, float] = {}
        self.nonexistent_users: Dict[str, float] = {}
        self.cooldowns: Dict[str, float] = {}

    def update(
        self,
        ts: float,
        weight: float,
        fast_tau: float,
        slow_tau: float,
        username: str = "",
        user_exists: bool = True,
    ) -> None:
        if ts >= self.last_ts:
            dt = ts - self.last_ts
            if (self.fast_score > 0 or self.slow_score > 0) and dt <= fast_tau:
                self.intervals.append(dt)
                if len(self.intervals) > 8:
                    self.intervals.pop(0)
            self.fast_score = self.fast_score * math.exp(-dt / fast_tau) + weight
            self.slow_score = self.slow_score * math.exp(-dt / slow_tau) + weight
            self.last_ts = ts
        else:
            # Baris log datang terlambat (out-of-order): tambahkan kontribusi yang telah meluruh tanpa memundurkan last_ts
            age = self.last_ts - ts
            self.fast_score += weight * math.exp(-age / fast_tau)
            self.slow_score += weight * math.exp(-age / slow_tau)

        ref_now = self.last_ts
        cutoff = ref_now - slow_tau
        self.distinct_users = {u: t for u, t in self.distinct_users.items() if t >= cutoff}
        self.nonexistent_users = {u: t for u, t in self.nonexistent_users.items() if t >= cutoff}

        effective_item_ts = min(ts, ref_now)
        if effective_item_ts >= cutoff and username:
            if username in self.distinct_users or len(self.distinct_users) < MAX_TRACKED_SET_ITEMS:
                self.distinct_users[username] = max(effective_item_ts, self.distinct_users.get(username, -1e9))
            if not user_exists:
                if username in self.nonexistent_users or len(self.nonexistent_users) < MAX_TRACKED_SET_ITEMS:
                    self.nonexistent_users[username] = max(effective_item_ts, self.nonexistent_users.get(username, -1e9))

    def decayed_scores(self, now: float, fast_tau: float, slow_tau: float) -> Tuple[float, float]:
        dt = max(0.0, now - self.last_ts)
        return (
            self.fast_score * math.exp(-dt / fast_tau),
            self.slow_score * math.exp(-dt / slow_tau),
        )


class _UserFailureState:
    __slots__ = ("fast_score", "slow_score", "last_ts", "distinct_ips", "cooldowns")

    def __init__(self, ts: float):
        self.fast_score: float = 0.0
        self.slow_score: float = 0.0
        self.last_ts: float = ts
        self.distinct_ips: Dict[str, float] = {}
        self.cooldowns: Dict[str, float] = {}

    def update(self, ts: float, weight: float, fast_tau: float, slow_tau: float, source_ip: str) -> None:
        if ts >= self.last_ts:
            dt = ts - self.last_ts
            self.fast_score = self.fast_score * math.exp(-dt / fast_tau) + weight
            self.slow_score = self.slow_score * math.exp(-dt / slow_tau) + weight
            self.last_ts = ts
        else:
            age = self.last_ts - ts
            self.fast_score += weight * math.exp(-age / fast_tau)
            self.slow_score += weight * math.exp(-age / slow_tau)

        cutoff = self.last_ts - slow_tau
        self.distinct_ips = {ip: t for ip, t in self.distinct_ips.items() if t >= cutoff}
        eff_ts = min(ts, self.last_ts)
        if eff_ts >= cutoff and (source_ip in self.distinct_ips or len(self.distinct_ips) < MAX_TRACKED_SET_ITEMS):
            self.distinct_ips[source_ip] = max(eff_ts, self.distinct_ips.get(source_ip, -1e9))

    def decayed_scores(self, now: float, fast_tau: float, slow_tau: float) -> Tuple[float, float]:
        dt = max(0.0, now - self.last_ts)
        return (
            self.fast_score * math.exp(-dt / fast_tau),
            self.slow_score * math.exp(-dt / slow_tau),
        )


class _BoundedMap:
    def __init__(self, capacity: int, factory):
        self.capacity = max(16, capacity)
        self._factory = factory
        self._data: OrderedDict = OrderedDict()

    def get_or_create(self, key: str, ts: float):
        if key in self._data:
            self._data.move_to_end(key)
            return self._data[key]
        if len(self._data) >= self.capacity:
            self._data.popitem(last=False)
        obj = self._factory(ts)
        self._data[key] = obj
        return obj

    def get(self, key: str):
        return self._data.get(key)


# =====================================================================
# Mesin Utama Web IDS & IPS
# =====================================================================

class WebIDSIPS:
    """Mesin utama Deteksi (IDS) & Pencegahan Aktif (IPS) Brute Force Web/API."""

    def __init__(self, config: Optional[WebBruteForceConfig] = None):
        self.config = config or WebBruteForceConfig()
        if self.config.fast_tau_seconds <= 0 or self.config.slow_tau_seconds <= 0:
            raise ValueError("fast_tau_seconds dan slow_tau_seconds harus > 0.")

        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self._ip_store = _BoundedMap(self.config.max_tracked_keys, _IPFailureState)
        self._user_store = _BoundedMap(self.config.max_tracked_keys, _UserFailureState)
        self._active_bans: Dict[str, BanRecord] = {}
        self._offense_history: OrderedDict[str, Tuple[int, float]] = OrderedDict()
        self._whitelist_nets = _compile_networks(self.config.whitelist)

    def is_whitelisted(self, ip_str: str) -> bool:
        canon = canonicalize_ip(ip_str)
        if not canon:
            return False
        return _ip_in_networks(canon, self._whitelist_nets)

    def is_ip_blocked(self, ip_str: str, now: Optional[float] = None) -> bool:
        canon = canonicalize_ip(ip_str)
        if not canon:
            return False
        now_ts = time.time() if now is None else now
        unban_fw_target: Optional[str] = None
        sync_snapshot: Optional[List[BanRecord]] = None

        with self._lock:
            rec = self._active_bans.get(canon)
            if not rec:
                return False
            if now_ts >= rec.expires_at:
                removed = self._active_bans.pop(canon, None)
                ip_st = self._ip_store.get(canon)
                if ip_st:
                    ip_st.distinct_users.clear()
                    ip_st.nonexistent_users.clear()
                    ip_st.fast_score = 0.0
                if removed and removed.os_firewall_applied:
                    unban_fw_target = canon
                sync_snapshot = list(self._active_bans.values())
                blocked = False
            else:
                blocked = True

        if unban_fw_target:
            self._unblock_ip_os_firewall(unban_fw_target)
        if sync_snapshot is not None:
            self._write_nginx_blocklist_atomic(sync_snapshot)
        return blocked

    def get_ban_retry_after(self, ip_str: str, now: Optional[float] = None) -> int:
        canon = canonicalize_ip(ip_str)
        if not canon:
            return 0
        now_ts = time.time() if now is None else now
        with self._lock:
            rec = self._active_bans.get(canon)
            if not rec:
                return 0
            return max(1, int(rec.expires_at - now_ts))

    def should_tarpit(self, ip_str: str, now: Optional[float] = None) -> bool:
        canon = canonicalize_ip(ip_str)
        if not canon or self.config.mode != "ips" or self.is_whitelisted(canon):
            return False
        now_ts = time.time() if now is None else now
        with self._lock:
            st = self._ip_store.get(canon)
            if not st:
                return False
            fast, _ = st.decayed_scores(now_ts, self.config.fast_tau_seconds, self.config.slow_tau_seconds)
            return fast >= (self.config.ip_fast_threshold * TARPIT_SCORE_RATIO)

    @staticmethod
    def _normalize_user(username: str) -> str:
        return username.strip().lower()

    @staticmethod
    def _has_offensive_ua(ua: str) -> bool:
        ua_low = ua.lower()
        return any(sig in ua_low for sig in OFFENSIVE_TOOL_SIGNATURES)

    @staticmethod
    def _is_robotic_cadence(intervals: List[float]) -> bool:
        if len(intervals) < ROBOTIC_MIN_SAMPLES:
            return False
        mean_dt = statistics.mean(intervals)
        if mean_dt <= ROBOTIC_BURST_FLOOR_SEC:
            return True
        return (statistics.stdev(intervals) / mean_dt) < ROBOTIC_MAX_CV

    def _cooldown_ready(self, cooldown_map: Dict[str, float], rule_name: str, now: float) -> bool:
        last_ts = cooldown_map.get(rule_name, -1e12)
        if now - last_ts >= self.config.alert_cooldown_seconds:
            cooldown_map[rule_name] = now
            return True
        return False

    def process_event(self, event: WebAuthEvent) -> List[WebAlert]:
        canon_ip = canonicalize_ip(event.source_ip)
        if not canon_ip:
            return []

        norm_user = self._normalize_user(event.username)
        safe_user = sanitize_display_text(norm_user or "<unknown>")
        safe_path = sanitize_display_text(event.path)
        ts = event.timestamp

        alerts: List[WebAlert] = []
        pending_fw_bans: List[str] = []
        nginx_snapshot: Optional[List[BanRecord]] = None

        with self._lock:
            if event.success:
                comp_alert = self._check_compromise_locked(canon_ip, norm_user, safe_user, safe_path, ts)
                if comp_alert:
                    alerts.append(comp_alert)
            elif event.is_auth_failure:
                alerts, pending_fw_bans, nginx_snapshot = self._process_failure_locked(
                    event, canon_ip, norm_user, safe_user, safe_path, ts
                )

        # Eksekusi operasi berat (Firewall Subprocess & Disk I/O) DI LUAR self._lock
        for ban_ip in pending_fw_bans:
            ok = self._block_ip_os_firewall(ban_ip)
            if ok:
                with self._lock:
                    rec = self._active_bans.get(ban_ip)
                    if rec:
                        rec.os_firewall_applied = True

        if nginx_snapshot is not None:
            self._write_nginx_blocklist_atomic(nginx_snapshot)

        for alert in alerts:
            self._record_alert(alert)

        return alerts

    def _check_compromise_locked(
        self,
        canon_ip: str,
        norm_user: str,
        safe_user: str,
        safe_path: str,
        ts: float,
    ) -> Optional[WebAlert]:
        ip_st = self._ip_store.get(canon_ip)
        usr_st = self._user_store.get(norm_user) if norm_user else None

        ip_fast, ip_slow = (
            ip_st.decayed_scores(ts, self.config.fast_tau_seconds, self.config.slow_tau_seconds)
            if ip_st else (0.0, 0.0)
        )
        usr_fast, _ = (
            usr_st.decayed_scores(ts, self.config.fast_tau_seconds, self.config.slow_tau_seconds)
            if usr_st else (0.0, 0.0)
        )

        if (
            ip_fast >= self.config.ip_fast_threshold * COMPROMISE_FAST_RATIO
            or ip_slow >= self.config.ip_fast_threshold * COMPROMISE_SLOW_RATIO
            or usr_fast >= self.config.distributed_user_threshold * COMPROMISE_FAST_RATIO
        ):
            return WebAlert(
                timestamp=ts,
                severity="CRITICAL",
                rule_name="WEB_COMPROMISE_FAIL_THEN_SUCCESS",
                source_ip=canon_ip,
                target_user=safe_user,
                path=safe_path,
                risk_score=96.0,
                action_taken="ALERT_AND_FLAG_SESSION_REVOCATION",
                message=(
                    f"Login Web/API SUKSES pada '{safe_user}' ({safe_path}) dari {canon_ip} "
                    f"setelah percobaan brute force (ip_fast={ip_fast:.2f})!"
                ),
                metadata={"ip_fast_score": round(ip_fast, 2), "user_fast_score": round(usr_fast, 2)},
            )
        return None

    def _process_failure_locked(
        self,
        event: WebAuthEvent,
        canon_ip: str,
        norm_user: str,
        safe_user: str,
        safe_path: str,
        ts: float,
    ) -> Tuple[List[WebAlert], List[str], Optional[List[BanRecord]]]:
        alerts: List[WebAlert] = []
        pending_fw: List[str] = []
        bans_changed = False

        offensive_ua = self._has_offensive_ua(event.user_agent)
        weight = 1.0 + (0.30 if not event.user_exists else 0.0) + (0.25 if offensive_ua else 0.0)

        ip_st: _IPFailureState = self._ip_store.get_or_create(canon_ip, ts)
        ip_st.update(
            ts=ts,
            weight=weight,
            fast_tau=self.config.fast_tau_seconds,
            slow_tau=self.config.slow_tau_seconds,
            username=norm_user,
            user_exists=event.user_exists,
        )

        usr_st: Optional[_UserFailureState] = None
        if norm_user:
            usr_st = self._user_store.get_or_create(norm_user, ts)
            usr_st.update(
                ts=ts,
                weight=1.0,
                fast_tau=self.config.fast_tau_seconds,
                slow_tau=self.config.slow_tau_seconds,
                source_ip=canon_ip,
            )

        robotic = self._is_robotic_cadence(ip_st.intervals)
        distinct_users = len(ip_st.distinct_users)
        enum_count = len(ip_st.nonexistent_users)

        # Rule 1: Single-IP High-Velocity Brute Force
        if ip_st.fast_score >= self.config.ip_fast_threshold:
            risk = min(
                95.0,
                55.0 + ip_st.fast_score * 4.0 + (10.0 if robotic else 0.0) + (10.0 if offensive_ua else 0.0),
            )
            action, newly_banned = self._plan_ips_action_locked(canon_ip, risk, "WEB_SINGLE_IP_BRUTE_FORCE", ts)
            if newly_banned:
                bans_changed = True
                if self.config.enable_os_firewall:
                    pending_fw.append(canon_ip)
            cd_ok = self._cooldown_ready(ip_st.cooldowns, "WEB_SINGLE_IP_BRUTE_FORCE", ts)
            if newly_banned or cd_ok:
                alerts.append(WebAlert(
                    timestamp=ts,
                    severity="HIGH" if risk >= 75.0 else "MEDIUM",
                    rule_name="WEB_SINGLE_IP_BRUTE_FORCE",
                    source_ip=canon_ip,
                    target_user=safe_user,
                    path=safe_path,
                    risk_score=round(risk, 1),
                    action_taken=action,
                    message=(
                        f"Brute force Web/API dari IP {canon_ip} ke {safe_path} "
                        f"(skor={ip_st.fast_score:.2f}, bot_cadence={robotic}, tool_ua={offensive_ua})"
                    ),
                    metadata={"fast_score": round(ip_st.fast_score, 2), "robotic": robotic, "scanner_ua": offensive_ua},
                ))

        # Rule 2: Password Spraying
        if distinct_users >= self.config.spray_distinct_users:
            action, newly_banned = self._plan_ips_action_locked(canon_ip, 86.0, "WEB_PASSWORD_SPRAYING", ts)
            if newly_banned:
                bans_changed = True
                if self.config.enable_os_firewall and canon_ip not in pending_fw:
                    pending_fw.append(canon_ip)
            cd_ok = self._cooldown_ready(ip_st.cooldowns, "WEB_PASSWORD_SPRAYING", ts)
            if newly_banned or cd_ok:
                alerts.append(WebAlert(
                    timestamp=ts,
                    severity="HIGH",
                    rule_name="WEB_PASSWORD_SPRAYING",
                    source_ip=canon_ip,
                    target_user=safe_user,
                    path=safe_path,
                    risk_score=86.0,
                    action_taken=action,
                    message=f"Password Spraying Web/API: IP {canon_ip} gagal login ke {distinct_users} akun unik.",
                    metadata={"distinct_users": distinct_users, "slow_score": round(ip_st.slow_score, 2)},
                ))

        # Rule 3: Username Enumeration
        if enum_count >= self.config.enumeration_threshold:
            action, newly_banned = self._plan_ips_action_locked(canon_ip, 80.0, "WEB_USERNAME_ENUMERATION", ts)
            if newly_banned:
                bans_changed = True
                if self.config.enable_os_firewall and canon_ip not in pending_fw:
                    pending_fw.append(canon_ip)
            cd_ok = self._cooldown_ready(ip_st.cooldowns, "WEB_USERNAME_ENUMERATION", ts)
            if newly_banned or cd_ok:
                alerts.append(WebAlert(
                    timestamp=ts,
                    severity="HIGH",
                    rule_name="WEB_USERNAME_ENUMERATION",
                    source_ip=canon_ip,
                    target_user=safe_user,
                    path=safe_path,
                    risk_score=80.0,
                    action_taken=action,
                    message=f"Username Enumeration: IP {canon_ip} mencoba {enum_count} akun tidak terdaftar.",
                    metadata={"nonexistent_users_tried": enum_count},
                ))

        # Rule 4: Distributed Account Brute Force
        if usr_st is not None:
            distinct_ips = len(usr_st.distinct_ips)
            if (
                usr_st.fast_score >= self.config.distributed_user_threshold
                and distinct_ips >= self.config.distributed_min_ips
                and self._cooldown_ready(usr_st.cooldowns, "WEB_DISTRIBUTED_ACCOUNT_ATTACK", ts)
            ):
                alerts.append(WebAlert(
                    timestamp=ts,
                    severity="HIGH",
                    rule_name="WEB_DISTRIBUTED_ACCOUNT_ATTACK",
                    source_ip=canon_ip,
                    target_user=safe_user,
                    path=safe_path,
                    risk_score=84.0,
                    action_taken="REQUIRE_STEP_UP_MFA_OR_CAPTCHA",
                    message=f"Serangan brute force terdistribusi terhadap akun '{safe_user}' dari {distinct_ips} IP berbeda!",
                    metadata={"distinct_ips": distinct_ips, "user_fast_score": round(usr_st.fast_score, 2)},
                ))

        snapshot = list(self._active_bans.values()) if bans_changed else None
        return alerts, pending_fw, snapshot

    def _next_offense_count_locked(self, canon_ip: str, now: float) -> int:
        prev = self._offense_history.get(canon_ip)
        if prev is not None:
            count, last_offense_ts = prev
            if now - last_offense_ts > (2 * self.config.max_ban_seconds):
                count = 0
            new_count = count + 1
            self._offense_history.move_to_end(canon_ip)
        else:
            if len(self._offense_history) >= self.config.max_tracked_keys:
                self._offense_history.popitem(last=False)
            new_count = 1
        self._offense_history[canon_ip] = (new_count, now)
        return new_count

    def _plan_ips_action_locked(self, canon_ip: str, risk_score: float, reason: str, now: float) -> Tuple[str, bool]:
        if self.config.mode != "ips":
            return "ALERT_ONLY_IDS_MODE", False
        if _ip_in_networks(canon_ip, self._whitelist_nets):
            return "WHITELISTED_NO_BLOCK", False
        if risk_score < MIN_IPS_BAN_RISK_SCORE:
            return "TARPIT_DELAY", False

        existing = self._active_bans.get(canon_ip)
        if existing and now < existing.expires_at:
            return f"ALREADY_BLOCKED_UNTIL_{int(existing.expires_at)}", False

        if len(self._active_bans) >= self.config.max_tracked_keys:
            expired = [k for k, r in self._active_bans.items() if now >= r.expires_at]
            for k in expired:
                self._active_bans.pop(k, None)

        offenses = self._next_offense_count_locked(canon_ip, now)
        shift = min(offenses - 1, MAX_BACKOFF_SHIFT)
        ban_duration = min(self.config.max_ban_seconds, self.config.base_ban_seconds * (1 << shift))
        expires_at = now + ban_duration

        self._active_bans[canon_ip] = BanRecord(
            ip=canon_ip,
            banned_at=now,
            expires_at=expires_at,
            offenses=offenses,
            reason=reason,
            os_firewall_applied=False,
        )
        return f"BLOCKED_IP_{ban_duration}S", True

    def cleanup_expired_bans(self, now: Optional[float] = None) -> List[str]:
        now_ts = time.time() if now is None else now
        unbanned: List[str] = []
        fw_unban_targets: List[str] = []
        snapshot: Optional[List[BanRecord]] = None

        with self._lock:
            expired_ips = [ip for ip, rec in self._active_bans.items() if now_ts >= rec.expires_at]
            if expired_ips:
                for ip in expired_ips:
                    rec = self._active_bans.pop(ip, None)
                    ip_st = self._ip_store.get(ip)
                    if ip_st:
                        ip_st.distinct_users.clear()
                        ip_st.nonexistent_users.clear()
                        ip_st.fast_score = 0.0
                    unbanned.append(ip)
                    if rec and rec.os_firewall_applied:
                        fw_unban_targets.append(ip)
                snapshot = list(self._active_bans.values())

        for ip in fw_unban_targets:
            self._unblock_ip_os_firewall(ip)
        if snapshot is not None:
            self._write_nginx_blocklist_atomic(snapshot)
        return unbanned

    def _write_nginx_blocklist_atomic(self, records: List[BanRecord]) -> None:
        """Menulis file konfigurasi deny Nginx secara atomik (.tmp + os.replace) agar bebas race-condition reload."""
        if not self.config.nginx_blocklist_path:
            return
        path = Path(self.config.nginx_blocklist_path)
        if path.is_symlink():
            return
        with self._io_lock:
            path.parent.mkdir(parents=True, exist_ok=True)
            lines = []
            for rec in records:
                safe_ip = canonicalize_ip(rec.ip)
                if safe_ip:
                    lines.append(f"deny {safe_ip}; # reason={rec.reason} expires={int(rec.expires_at)}")
            content = "\n".join(lines) + ("\n" if lines else "")

            fd, tmp_name = tempfile.mkstemp(prefix=".nginx_deny_", suffix=".tmp", dir=str(path.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    if os.chmod in os.supports_fd:
                        try:
                            os.chmod(fh.fileno(), 0o640)
                        except OSError:
                            pass
                    fh.write(content)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_name, path)
            except OSError:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    @staticmethod
    def _block_ip_os_firewall(ip: str) -> bool:
        canon = canonicalize_ip(ip)
        if not canon:
            return False
        addr = ipaddress.ip_address(canon)
        rule_name = f"WEB_IPS_BLOCK_{canon}"
        sys_name = platform.system().lower()
        try:
            if sys_name == "windows":
                cmd = [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}", "dir=in", "action=block", f"remoteip={canon}",
                ]
            else:
                bin_name = "ip6tables" if addr.version == 6 else "iptables"
                cmd = [bin_name, "-w", "2", "-I", "INPUT", "-s", canon, "-j", "DROP"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, shell=False)
            return res.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    @staticmethod
    def _unblock_ip_os_firewall(ip: str) -> bool:
        canon = canonicalize_ip(ip)
        if not canon:
            return False
        addr = ipaddress.ip_address(canon)
        rule_name = f"WEB_IPS_BLOCK_{canon}"
        sys_name = platform.system().lower()
        try:
            if sys_name == "windows":
                cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"]
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, shell=False)
                return res.returncode == 0
            bin_name = "ip6tables" if addr.version == 6 else "iptables"
            removed_any = False
            for _ in range(4):
                res = subprocess.run(
                    [bin_name, "-w", "2", "-D", "INPUT", "-s", canon, "-j", "DROP"],
                    capture_output=True, text=True, timeout=5, shell=False,
                )
                if res.returncode != 0:
                    break
                removed_any = True
            return removed_any
        except (OSError, subprocess.SubprocessError):
            return False

    def _record_alert(self, alert: WebAlert) -> None:
        if not self.config.quiet:
            ts_str = datetime.fromtimestamp(alert.timestamp).strftime("%Y-%m-%d %H:%M:%S")
            print(
                f"[{ts_str}] [{alert.severity}] {alert.rule_name} | IP={alert.source_ip} "
                f"| User={alert.target_user} | Score={alert.risk_score} | Action={alert.action_taken}\n"
                f"    -> {alert.message}",
                flush=True,
            )
        if not self.config.alert_log_path:
            return

        out_path = Path(self.config.alert_log_path)
        if out_path.is_symlink():
            return
        with self._io_lock:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(str(out_path), flags, 0o600)
                with os.fdopen(fd, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps(asdict(alert), ensure_ascii=False) + "\n")
            except OSError:
                pass


# =====================================================================
# Real-Time Log Tailer (Inode-Aware & Partial-Line Safe)
# =====================================================================

def tail_log_file(log_path: str, engine: WebIDSIPS, poll_interval: float = 0.5) -> None:
    """Memantau file log Web secara real-time, mendeteksi logrotate (inode/size), & tidak memotong baris parsial."""
    path = Path(log_path)
    print(f"[*] Web IDS/IPS ({engine.config.mode.upper()}) memantau file log: {path}", flush=True)

    offset = 0
    last_inode: Optional[Tuple[int, int]] = None
    if path.exists():
        st = path.stat()
        offset = st.st_size
        last_inode = (st.st_dev, st.st_ino) if st.st_ino else None

    while True:
        engine.cleanup_expired_bans()
        if path.exists():
            st = path.stat()
            cur_inode = (st.st_dev, st.st_ino) if st.st_ino else None
            if (cur_inode and last_inode and cur_inode != last_inode) or st.st_size < offset:
                offset = 0
            last_inode = cur_inode

            if st.st_size > offset:
                with path.open("rb") as fh:
                    fh.seek(offset)
                    chunk = fh.read()
                last_nl = chunk.rfind(b"\n")
                if last_nl != -1:
                    complete_bytes = chunk[: last_nl + 1]
                    offset += len(complete_bytes)
                    for raw_line in complete_bytes.splitlines():
                        line = raw_line.decode("utf-8", errors="replace")
                        ev = parse_web_log_line(
                            line,
                            trusted_proxies=engine.config.trusted_proxies,
                            auth_paths=engine.config.auth_paths,
                        )
                        if ev:
                            engine.process_event(ev)
        time.sleep(poll_interval)


# =====================================================================
# Real-Time HTTP Reverse-Proxy Auth Guard (Hardened)
# =====================================================================

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Mencegah proxy mengikuti redirect 302 secara internal agar header Set-Cookie login sampai ke browser."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _extract_username_from_request_body(content_type: str, body_bytes: bytes) -> str:
    if not body_bytes:
        return ""
    ctype = content_type.lower()
    text_body = body_bytes.decode("utf-8", errors="ignore")
    if "application/json" in ctype:
        try:
            parsed = json.loads(text_body)
            if isinstance(parsed, dict):
                return str(parsed.get("username") or parsed.get("email") or parsed.get("user") or "")
        except json.JSONDecodeError:
            return ""
    elif "application/x-www-form-urlencoded" in ctype:
        form = urllib.parse.parse_qs(text_body)
        for k in ("username", "email", "user"):
            if k in form and form[k]:
                return form[k][0]
    return ""


def make_guard_handler(engine: WebIDSIPS, upstream_base_url: str):
    """Membuat HTTP Reverse-Proxy Guard Handler yang menerapkan IPS (HTTP 429 & Tarpit) secara inline."""
    base_clean = upstream_base_url.rstrip("/")
    expected_netloc = urllib.parse.urlsplit(base_clean).netloc
    upstream_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    conn_semaphore = threading.BoundedSemaphore(128)
    tarpit_semaphore = threading.BoundedSemaphore(32)

    class AuthGuardHandler(BaseHTTPRequestHandler):
        timeout = 10

        def _send_json_error(self, code: int, message: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
            payload = json.dumps({"error": message}).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            if extra_headers:
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        def _handle_proxy(self) -> None:
            if not conn_semaphore.acquire(blocking=False):
                self.close_connection = True
                self._send_json_error(503, "Server Busy")
                return

            try:
                # 1. Validasi Anti-SSRF pada request path
                if (
                    not self.path.startswith("/")
                    or self.path.startswith("//")
                    or any(c in self.path for c in ("\r", "\n", "\x00"))
                ):
                    self.close_connection = True
                    self._send_json_error(400, "Invalid Request Target")
                    return

                target_url = base_clean + self.path
                if urllib.parse.urlsplit(target_url).netloc != expected_netloc:
                    self.close_connection = True
                    self._send_json_error(400, "Invalid Upstream Authority")
                    return

                # 2. Ekstrak Client IP secara aman & cek blokir aktif IPS
                direct_ip = self.client_address[0]
                xff = self.headers.get("X-Forwarded-For")
                client_ip = extract_safe_client_ip(direct_ip, xff, engine.config.trusted_proxies) or direct_ip

                if engine.config.mode == "ips" and engine.is_ip_blocked(client_ip):
                    retry_after = engine.get_ban_retry_after(client_ip)
                    self._send_json_error(
                        429,
                        "Too Many Authentication Attempts",
                        extra_headers={"Retry-After": str(retry_after)},
                    )
                    return

                # 3. Validasi Framing HTTP (Tolak Transfer-Encoding chunked & batas Content-Length)
                if self.headers.get("Transfer-Encoding"):
                    self.close_connection = True
                    self._send_json_error(501, "Chunked Transfer-Encoding Not Supported")
                    return

                raw_cl = self.headers.get("Content-Length")
                content_len = 0
                if raw_cl is not None:
                    if "," in raw_cl:
                        self.close_connection = True
                        self._send_json_error(400, "Duplicate Content-Length")
                        return
                    try:
                        content_len = int(raw_cl.strip())
                    except ValueError:
                        self.close_connection = True
                        self._send_json_error(400, "Invalid Content-Length")
                        return
                    if content_len < 0:
                        self.close_connection = True
                        self._send_json_error(400, "Negative Content-Length")
                        return
                    if content_len > MAX_PROXY_BODY_BYTES:
                        self.close_connection = True
                        self._send_json_error(413, "Request Entity Too Large")
                        return

                # 4. Terapkan Tarpit Delay dengan kuota thread terbatas (mencegah thread exhaustion)
                if engine.config.tarpit_delay_seconds > 0 and engine.should_tarpit(client_ip):
                    if tarpit_semaphore.acquire(blocking=False):
                        try:
                            time.sleep(engine.config.tarpit_delay_seconds)
                        finally:
                            tarpit_semaphore.release()

                body_bytes = self.rfile.read(content_len) if content_len > 0 else b""
                is_auth_req = is_auth_endpoint(self.path, engine.config.auth_paths)
                username = (
                    _extract_username_from_request_body(self.headers.get("Content-Type", ""), body_bytes)
                    if is_auth_req else ""
                )

                # 5. Teruskan ke Upstream dengan menimpa header X-Forwarded-For palsu dari klien
                req = urllib.request.Request(target_url, data=body_bytes if body_bytes else None, method=self.command)
                strip_headers = {
                    "host", "content-length", "transfer-encoding", "connection",
                    "accept-encoding", "x-forwarded-for", "x-real-ip", "forwarded",
                }
                for hdr_k, hdr_v in self.headers.items():
                    if hdr_k.lower() not in strip_headers:
                        req.add_header(hdr_k, hdr_v)
                req.add_header("X-Forwarded-For", client_ip)

                status_code = 502
                resp_body = b'{"error": "Bad Gateway"}'
                resp_headers: Iterable[Tuple[str, str]] = [("Content-Type", "application/json")]

                try:
                    with upstream_opener.open(req, timeout=10) as resp:
                        status_code = resp.status
                        resp_body = resp.read(MAX_PROXY_RESP_BYTES)
                        resp_headers = list(resp.getheaders())
                except urllib.error.HTTPError as exc:
                    status_code = exc.code
                    resp_body = exc.read(MAX_PROXY_RESP_BYTES)
                    resp_headers = list(exc.headers.items())
                    exc.close()
                except urllib.error.URLError:
                    pass

                # 6. Catat hasil autentikasi ke mesin IDS/IPS (jangan hitung preflight OPTIONS sebagai gagal login)
                if is_auth_req and self.command != "OPTIONS":
                    engine.process_event(WebAuthEvent(
                        timestamp=time.time(),
                        source_ip=client_ip,
                        method=self.command,
                        path=self.path,
                        status_code=status_code,
                        username=username,
                        user_exists=(status_code != 404),
                        user_agent=self.headers.get("User-Agent", ""),
                    ))

                self.send_response(status_code)
                for k, v in resp_headers:
                    if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(resp_body)
            finally:
                conn_semaphore.release()

        def do_GET(self) -> None:
            self._handle_proxy()

        def do_POST(self) -> None:
            self._handle_proxy()

        def do_PUT(self) -> None:
            self._handle_proxy()

        def do_PATCH(self) -> None:
            self._handle_proxy()

        def do_DELETE(self) -> None:
            self._handle_proxy()

        def do_OPTIONS(self) -> None:
            self._handle_proxy()

        def do_HEAD(self) -> None:
            self._handle_proxy()

        def log_message(self, fmt: str, *args) -> None:
            return

    return AuthGuardHandler


def run_http_guard_server(host: str, port: int, upstream: str, engine: WebIDSIPS) -> None:
    stop_evt = threading.Event()

    def _cleanup_worker() -> None:
        while not stop_evt.wait(5.0):
            engine.cleanup_expired_bans()

    cleaner = threading.Thread(target=_cleanup_worker, daemon=True)
    cleaner.start()

    handler_cls = make_guard_handler(engine, upstream)
    server = ThreadingHTTPServer((host, port), handler_cls)
    print(f"[*] Web HTTP Auth Guard ({engine.config.mode.upper()}) aktif di http://{host}:{port} -> {upstream}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Menghentikan HTTP Auth Guard...", flush=True)
    finally:
        stop_evt.set()
        server.server_close()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Modul 1: Web/API Brute-Force IDS & IPS (Mandiri)")
    parser.add_argument("--mode", choices=["ids", "ips"], default="ids", help="Mode operasi: ids (deteksi) atau ips (blokir aktif)")
    parser.add_argument("--log-file", help="Path file access.log (Nginx/Apache Combined atau JSON) untuk dipantau live")
    parser.add_argument("--guard-port", type=int, help="Jalankan sebagai HTTP Reverse-Proxy Auth Guard pada port ini")
    parser.add_argument("--guard-host", default="127.0.0.1", help="Bind host untuk HTTP Auth Guard")
    parser.add_argument("--upstream", default="http://127.0.0.1:5000", help="URL aplikasi backend yang dilindungi")
    parser.add_argument("--ban-seconds", type=int, default=300, help="Durasi blokir awal dalam detik (Exponential Backoff)")
    parser.add_argument("--whitelist", default="127.0.0.0/8,::1", help="Daftar IP/CIDR whitelist dipisah koma")
    parser.add_argument("--trusted-proxies", default="", help="Daftar IP/CIDR reverse proxy tepercaya untuk X-Forwarded-For")
    parser.add_argument("--alert-log", default="alerts_web.jsonl", help="File output alert JSONL")
    parser.add_argument("--nginx-blocklist", default="blocked_ips_nginx.conf", help="File output daftar deny Nginx")
    parser.add_argument("--enable-os-firewall", action="store_true", help="Juga blokir IP di Firewall OS (butuh Admin/root)")
    args = parser.parse_args(argv)

    if args.ban_seconds <= 0:
        parser.error("--ban-seconds harus lebih besar dari 0.")

    whitelist = [x.strip() for x in args.whitelist.split(",") if x.strip()]
    proxies = {x.strip() for x in args.trusted_proxies.split(",") if x.strip()}
    try:
        _compile_networks(whitelist)
        _compile_networks(proxies)
    except ValueError as exc:
        parser.error(f"Format IP/CIDR tidak valid pada whitelist atau trusted-proxies: {exc}")

    cfg = WebBruteForceConfig(
        mode=args.mode,
        base_ban_seconds=args.ban_seconds,
        whitelist=whitelist,
        trusted_proxies=proxies,
        alert_log_path=args.alert_log,
        nginx_blocklist_path=args.nginx_blocklist,
        enable_os_firewall=args.enable_os_firewall,
    )
    engine = WebIDSIPS(cfg)

    if args.guard_port:
        run_http_guard_server(args.guard_host, args.guard_port, args.upstream, engine)
        return 0
    if args.log_file:
        tail_log_file(args.log_file, engine)
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
