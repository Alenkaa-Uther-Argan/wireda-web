#!/usr/bin/env python3
"""
Simulator Serangan Brute Force Level Web & REST API (Modul 1)
-------------------------------------------------------------
Mendemonstrasikan cara kerja IDS & IPS Web secara mandiri tanpa mengganggu server asli:
1. High-velocity Single-IP Brute Force dengan tool otomatis (Hydra) -> IPS Auto-Ban + Nginx deny.
2. Low-and-Slow Password Spraying ke banyak akun karyawan -> IPS Auto-Ban.
3. Distributed Botnet Attack ke satu akun VIP -> Rekomendasi Step-Up MFA (tanpa mengunci akun).
4. Compromise Correlation (Fail-then-Success) -> Alert CRITICAL saat login sukses setelah brute force.
"""

from pathlib import Path
import time

from web_ids_ips import WebBruteForceConfig, WebIDSIPS, parse_json_auth_log, parse_nginx_combined_log


def run_simulation() -> None:
    out_dir = Path(__file__).resolve().parent / "sim_output"
    out_dir.mkdir(exist_ok=True)
    alert_file = out_dir / "alerts_web_sim.jsonl"
    nginx_file = out_dir / "blocked_ips_nginx.conf"

    if alert_file.exists():
        alert_file.unlink()
    if nginx_file.exists():
        nginx_file.unlink()

    cfg = WebBruteForceConfig(
        mode="ips",
        ip_fast_threshold=4.5,
        spray_distinct_users=5,
        distributed_user_threshold=6.0,
        base_ban_seconds=120,
        alert_log_path=str(alert_file),
        nginx_blocklist_path=str(nginx_file),
        enable_os_firewall=False,
    )
    engine = WebIDSIPS(cfg)
    now = time.time()

    print("=" * 76)
    print("SIMULASI MODUL 1: WEB & REST API BRUTE-FORCE IDS + IPS")
    print("=" * 76)

    print("\n[Skenario 1] Single-IP Brute Force dengan Hydra pada Nginx Log (/api/login)")
    for i in range(6):
        log_line = (
            f'203.0.113.55 - - [31/Dec/2026:20:10:0{i} +0700] '
            f'"POST /api/login?username=admin HTTP/1.1" 401 128 "-" "Hydra/9.5"'
        )
        ev = parse_nginx_combined_log(log_line)
        if ev:
            ev.timestamp = now + i * 1.0
            engine.process_event(ev)

    print(f"Status Blokir IPS untuk 203.0.113.55: {engine.is_ip_blocked('203.0.113.55', now=now + 6)}")

    print("\n[Skenario 2] Low-and-Slow Password Spraying (1 IP mencoba 5 akun berbeda)")
    for idx, user in enumerate(["budi", "siti", "andi", "dewi", "rudi"]):
        raw_json = (
            f'{{"timestamp": {now + 100 + idx * 25}, "ip": "198.51.100.77", '
            f'"method": "POST", "path": "/api/v1/auth", "status": 401, "username": "{user}"}}'
        )
        ev = parse_json_auth_log(raw_json)
        if ev:
            engine.process_event(ev)

    print("\n[Skenario 3] Distributed Botnet Brute Force ke 1 akun VIP (7 IP berbeda)")
    for i in range(7):
        raw_json = (
            f'{{"timestamp": {now + 400 + i * 2}, "ip": "203.0.113.{150 + i}", '
            f'"method": "POST", "path": "/oauth/token", "status": 401, "username": "direktur@perusahaan.co.id"}}'
        )
        ev = parse_json_auth_log(raw_json)
        if ev:
            engine.process_event(ev)

    print("\n[Skenario 4] Korelasi Kompromi (Fail-then-Success / Account Takeover)")
    # Simulasikan 4 kegagalan tepat di bawah ambang blokir penuh, diikuti 1 login sukses (HTTP 200)
    for i in range(4):
        raw_json = (
            f'{{"timestamp": {now + 600 + i * 1.0}, "ip": "198.51.100.210", '
            f'"method": "POST", "path": "/login", "status": 401, "username": "bendahara"}}'
        )
        ev = parse_json_auth_log(raw_json)
        if ev:
            engine.process_event(ev)

    success_json = (
        f'{{"timestamp": {now + 605.0}, "ip": "198.51.100.210", '
        f'"method": "POST", "path": "/login", "status": 200, "username": "bendahara"}}'
    )
    ev = parse_json_auth_log(success_json)
    if ev:
        engine.process_event(ev)

    print("\n" + "-" * 76)
    print(f"[+] File Alert JSONL tersimpan di      : {alert_file}")
    print(f"[+] File Nginx Deny Blocklist dibuat di: {nginx_file}")
    if nginx_file.exists():
        print("[+] Isi daftar blokir Nginx aktif:")
        for line in nginx_file.read_text(encoding="utf-8").strip().splitlines():
            print(f"    {line}")


if __name__ == "__main__":
    run_simulation()
