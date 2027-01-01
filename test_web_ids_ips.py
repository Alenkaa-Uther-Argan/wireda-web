from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from web_ids_ips import (
    WebAuthEvent,
    WebBruteForceConfig,
    WebIDSIPS,
    canonicalize_ip,
    is_auth_endpoint,
    make_guard_handler,
    parse_json_auth_log,
    parse_nginx_combined_log,
    sanitize_display_text,
)


class TestWebLogParsersAndSecurityBoundaries(unittest.TestCase):
    def test_canonicalizes_ipv6_unwraps_ipv4_mapped_and_rejects_scope_id_injection(self):
        self.assertEqual(canonicalize_ip("2001:0DB8:0000:0000:0000::0001"), "2001:db8::1")
        self.assertEqual(canonicalize_ip("::ffff:203.0.113.5"), "203.0.113.5")
        self.assertEqual(canonicalize_ip("::ffff:127.0.0.1"), "127.0.0.1")
        # CRITICAL-03: IPv6 scope_id (%) wajib ditolak agar tidak bisa menginjeksi direktif Nginx
        self.assertIsNone(canonicalize_ip("fe80::1%eth0; allow all"))
        self.assertIsNone(canonicalize_ip("fe80::1%1"))

    def test_parses_nginx_combined_log_and_ignores_untrusted_xff(self):
        line = (
            '198.51.100.25 - - [31/Dec/2026:20:00:01 +0700] '
            '"POST /api/login HTTP/1.1" 401 142 "-" "Mozilla/5.0" "1.2.3.4"'
        )
        ev = parse_nginx_combined_log(line, trusted_proxies={"10.0.0.1"})
        self.assertIsNotNone(ev)
        self.assertEqual(ev.source_ip, "198.51.100.25")
        self.assertEqual(ev.method, "POST")
        self.assertEqual(ev.path, "/api/login")
        self.assertEqual(ev.status_code, 401)
        self.assertFalse(ev.success)

    def test_walks_xff_right_to_left_defeating_leftmost_xff_spoofing(self):
        # CRITICAL-03: Penyerang (203.0.113.77) mengirim header palsu "X-Forwarded-For: 127.0.0.1"
        # Proxy tepercaya (10.0.0.2 & 10.0.0.1) menambahkan IP penyerang di sisi kanan:
        line = (
            '10.0.0.1 - - [31/Dec/2026:20:00:02 +0700] '
            '"POST /login HTTP/1.1" 401 98 "-" "Hydra/9.5" "127.0.0.1, 203.0.113.77, 10.0.0.2"'
        )
        ev = parse_nginx_combined_log(line, trusted_proxies={"10.0.0.0/24"})
        self.assertIsNotNone(ev)
        self.assertEqual(ev.source_ip, "203.0.113.77")
        self.assertEqual(ev.user_agent, "Hydra/9.5")

    def test_normalizes_encoded_and_dot_segment_auth_paths_without_false_suffix_match(self):
        # HIGH-02: Bypass URL encoding, double slash, dot-segment, dan matrix parameter
        self.assertTrue(is_auth_endpoint("/api/%6cogin"))
        self.assertTrue(is_auth_endpoint("/api/./login"))
        self.assertTrue(is_auth_endpoint("//api//v1//auth/token"))
        self.assertTrue(is_auth_endpoint("/public/../login;jsessionid=xyz"))
        # Jangan false-positive pada halaman statis yang kebetulan berakhiran /auth
        self.assertFalse(is_auth_endpoint("/static/docs/auth"))

    def test_parses_json_auth_log_safely_with_iso_timestamp_and_malformed_fields(self):
        raw = json.dumps({
            "timestamp": "2026-12-31T20:00:00+07:00",
            "ip": "203.0.113.99",
            "method": "POST",
            "path": "/api/v1/auth/login",
            "status": "401",
            "username": "  Admin  ",
            "user_exists": "false",
            "user_agent": "Hydra/9.5",
        })
        ev = parse_json_auth_log(raw)
        self.assertIsNotNone(ev)
        self.assertEqual(ev.source_ip, "203.0.113.99")
        self.assertFalse(ev.user_exists)
        self.assertFalse(ev.success)

        # Baris JSON dengan status rusak tidak boleh membuat daemon crash
        bad_raw = json.dumps({"timestamp": "not-a-date", "ip": "203.0.113.99", "path": "/login", "status": "ERR"})
        self.assertIsNone(parse_json_auth_log(bad_raw))

    def test_sanitizes_terminal_ansi_and_control_characters(self):
        dirty = "admin\x1b[31m\r\nFAKE_ALERT"
        cleaned = sanitize_display_text(dirty)
        self.assertNotIn("\x1b", cleaned)
        self.assertNotIn("\r", cleaned)
        self.assertNotIn("\n", cleaned)

    def test_ignores_non_auth_static_requests(self):
        line = (
            '198.51.100.10 - - [31/Dec/2026:20:00:01 +0700] '
            '"GET /assets/logo.png HTTP/1.1" 404 512 "-" "Mozilla/5.0"'
        )
        self.assertIsNone(parse_nginx_combined_log(line))


class TestWebIDSIPSDetectionAndPrevention(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.alert_path = Path(self.tmp_dir.name) / "alerts_web.jsonl"
        self.nginx_deny_path = Path(self.tmp_dir.name) / "blocked_ips_nginx.conf"
        self.cfg = WebBruteForceConfig(
            mode="ips",
            ip_fast_threshold=4.5,
            spray_distinct_users=5,
            distributed_user_threshold=6.0,
            enumeration_threshold=4,
            base_ban_seconds=60,
            alert_cooldown_seconds=15.0,
            whitelist=["127.0.0.0/8", "::1", "192.168.100.1"],
            alert_log_path=str(self.alert_path),
            nginx_blocklist_path=str(self.nginx_deny_path),
            enable_os_firewall=False,
            quiet=True,
        )
        self.engine = WebIDSIPS(self.cfg)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_detects_single_ip_brute_force_coalesces_duplicate_alerts_and_blocks(self):
        base_ts = 1_000_000.0
        alerts = []
        for i in range(10):
            ev = WebAuthEvent(
                timestamp=base_ts + i * 0.5,
                source_ip="203.0.113.10",
                method="POST",
                path="/api/login",
                status_code=401,
                username="admin",
                user_agent="Hydra/9.5",
            )
            alerts.extend(self.engine.process_event(ev))

        bf_alerts = [a for a in alerts if a.rule_name == "WEB_SINGLE_IP_BRUTE_FORCE"]
        # Alert cooldown mencegah banjir 10 alert identik dalam 5 detik
        self.assertEqual(len(bf_alerts), 1)
        self.assertTrue(self.engine.is_ip_blocked("203.0.113.10", now=base_ts + 7.0))
        self.assertIn("deny 203.0.113.10;", self.nginx_deny_path.read_text(encoding="utf-8"))
        self.assertTrue(self.alert_path.exists())

    def test_ipv6_canonicalization_prevents_ban_evasion_and_protects_ipv4_mapped_whitelist(self):
        base_ts = 1_500_000.0
        variants = [
            "2001:db8::1",
            "2001:0db8::1",
            "2001:0DB8:0:0::1",
            "2001:db8:0000:0000:0000:0000:0000:0001",
            "2001:DB8::0001",
        ]
        for idx, ip_var in enumerate(variants):
            self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + idx * 1.0,
                source_ip=ip_var,
                method="POST",
                path="/login",
                status_code=401,
                username="admin",
            ))
        self.assertTrue(self.engine.is_ip_blocked("2001:0db8:0::1", now=base_ts + 6.0))

        # ::ffff:127.0.0.1 harus dikenali sebagai 127.0.0.1 (masuk Whitelist 127.0.0.0/8)
        for i in range(8):
            self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + i,
                source_ip="::ffff:127.0.0.1",
                method="POST",
                path="/login",
                status_code=401,
                username="admin",
            ))
        self.assertFalse(self.engine.is_ip_blocked("127.0.0.1", now=base_ts + 10.0))

    def test_detects_password_spraying_and_expires_old_distinct_users_individually(self):
        base_ts = 2_000_000.0
        # 3 user salah ketik di menit ke-0, lalu 2 user lain salah ketik tiap 20 menit (normal di NAT kantor)
        for idx, user in enumerate(["u1", "u2", "u3"]):
            self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + idx * 10.0,
                source_ip="198.51.100.44",
                method="POST",
                path="/login",
                status_code=401,
                username=user,
            ))
        # 25 menit kemudian u4 gagal, dan 40 menit kemudian (u1..u3 sudah lewat slow_tau=1800s!) u5 gagal
        self.engine.process_event(WebAuthEvent(
            timestamp=base_ts + 1500.0,
            source_ip="198.51.100.44",
            method="POST",
            path="/login",
            status_code=401,
            username="u4",
        ))
        alerts_nat = self.engine.process_event(WebAuthEvent(
            timestamp=base_ts + 2400.0,
            source_ip="198.51.100.44",
            method="POST",
            path="/login",
            status_code=401,
            username="u5",
        ))
        # Karena u1..u3 sudah kedaluwarsa (>1800s), tersisa u4 & u5 (2 < 5) -> TIDAK false-ban kantor!
        self.assertFalse(any(a.rule_name == "WEB_PASSWORD_SPRAYING" for a in alerts_nat))

        # Sebaliknya, 5 akun berbeda dalam 2 menit harus tetap terdeteksi sebagai Password Spraying
        spray_alerts = []
        for idx, user in enumerate(["alice", "bob", "charlie", "david", "eve"]):
            spray_alerts.extend(self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + 3000.0 + idx * 15.0,
                source_ip="198.51.100.45",
                method="POST",
                path="/login",
                status_code=401,
                username=user,
            )))
        self.assertTrue(any(a.rule_name == "WEB_PASSWORD_SPRAYING" for a in spray_alerts))
        self.assertTrue(self.engine.is_ip_blocked("198.51.100.45", now=base_ts + 3100.0))

    def test_out_of_order_timestamps_do_not_wipe_fast_score(self):
        base_ts = 2_200_000.0
        for i in range(4):
            self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + 100.0 + i,
                source_ip="203.0.113.88",
                method="POST",
                path="/login",
                status_code=401,
                username="admin",
            ))
        # Masuk 1 baris log terlambat (timestamp mundur 50 detik) diikuti baris baru pada t+104
        self.engine.process_event(WebAuthEvent(
            timestamp=base_ts + 50.0,
            source_ip="203.0.113.88",
            method="POST",
            path="/login",
            status_code=401,
            username="admin",
        ))
        alerts = self.engine.process_event(WebAuthEvent(
            timestamp=base_ts + 104.0,
            source_ip="203.0.113.88",
            method="POST",
            path="/login",
            status_code=401,
            username="admin",
        ))
        self.assertTrue(any(a.rule_name == "WEB_SINGLE_IP_BRUTE_FORCE" for a in alerts))

    def test_detects_username_enumeration_and_distributed_attack_and_compromise(self):
        base_ts = 3_000_000.0
        enum_alerts = []
        for idx, ghost in enumerate(["g1", "g2", "g3", "g4"]):
            enum_alerts.extend(self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + idx * 5.0,
                source_ip="198.51.100.71",
                method="POST",
                path="/api/auth",
                status_code=401,
                username=ghost,
                user_exists=False,
            )))
        self.assertTrue(any(a.rule_name == "WEB_USERNAME_ENUMERATION" for a in enum_alerts))

        dist_alerts = []
        for i in range(7):
            dist_alerts.extend(self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + i * 2.0,
                source_ip=f"203.0.113.{100 + i}",
                method="POST",
                path="/api/auth",
                status_code=401,
                username="ceo@company.id",
            )))
        self.assertTrue(any(a.rule_name == "WEB_DISTRIBUTED_ACCOUNT_ATTACK" for a in dist_alerts))

        ids_engine = WebIDSIPS(WebBruteForceConfig(
            mode="ids", ip_fast_threshold=4.0, alert_log_path=str(self.alert_path), quiet=True
        ))
        for i in range(5):
            ids_engine.process_event(WebAuthEvent(
                timestamp=base_ts + i, source_ip="198.51.100.88", method="POST", path="/login", status_code=401, username="fin"
            ))
        comp = ids_engine.process_event(WebAuthEvent(
            timestamp=base_ts + 6, source_ip="198.51.100.88", method="POST", path="/login", status_code=302, username="fin"
        ))
        self.assertTrue(any(a.rule_name == "WEB_COMPROMISE_FAIL_THEN_SUCCESS" for a in comp))

    def test_whitelist_never_gets_blocked_and_ttl_auto_unbans(self):
        base_ts = 5_000_000.0
        for i in range(8):
            self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + i,
                source_ip="192.168.100.1",
                method="POST",
                path="/login",
                status_code=401,
                username="admin",
            ))
        self.assertFalse(self.engine.is_ip_blocked("192.168.100.1", now=base_ts + 10))

        for i in range(6):
            self.engine.process_event(WebAuthEvent(
                timestamp=base_ts + i,
                source_ip="203.0.113.200",
                method="POST",
                path="/login",
                status_code=401,
                username="admin",
            ))
        self.assertTrue(self.engine.is_ip_blocked("203.0.113.200", now=base_ts + 10))
        self.engine.cleanup_expired_bans(now=base_ts + 120)
        self.assertFalse(self.engine.is_ip_blocked("203.0.113.200", now=base_ts + 120))

    def test_http_guard_blocks_429_preserves_302_redirect_supports_options_and_blocks_ssrf(self):
        seen_xff = []

        class UpstreamApp(BaseHTTPRequestHandler):
            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
                self.end_headers()

            def do_POST(self):
                seen_xff.append(self.headers.get("X-Forwarded-For", ""))
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw = self.rfile.read(length) if length else b""
                if b'"good"' in raw:
                    self.send_response(302)
                    self.send_header("Location", "/dashboard")
                    self.send_header("Set-Cookie", "sid=abc123; HttpOnly")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b'{"status":"invalid"}'
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, fmt, *args):
                return

        upstream_srv = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamApp)
        up_port = upstream_srv.server_address[1]
        threading.Thread(target=upstream_srv.serve_forever, daemon=True).start()

        guard_cfg = WebBruteForceConfig(
            mode="ips",
            ip_fast_threshold=3.5,
            tarpit_delay_seconds=0.0,
            whitelist=[],
            alert_log_path=str(self.alert_path),
            quiet=True,
        )
        guard_engine = WebIDSIPS(guard_cfg)
        guard_srv = ThreadingHTTPServer(
            ("127.0.0.1", 0),
            make_guard_handler(guard_engine, f"http://127.0.0.1:{up_port}"),
        )
        g_port = guard_srv.server_address[1]
        threading.Thread(target=guard_srv.serve_forever, daemon=True).start()

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

        try:
            # 1) OPTIONS preflight harus berhasil (204), bukan 501
            opt_req = urllib.request.Request(f"http://127.0.0.1:{g_port}/api/login", method="OPTIONS")
            with opener.open(opt_req, timeout=3) as resp:
                self.assertEqual(resp.status, 204)

            # 2) Login sukses 302 harus meneruskan status 302 & Set-Cookie serta menimpa XFF palsu dari klien
            ok_req = urllib.request.Request(
                f"http://127.0.0.1:{g_port}/api/login",
                data=b'{"username":"admin","password":"good"}',
                headers={"Content-Type": "application/json", "X-Forwarded-For": "8.8.8.8"},
                method="POST",
            )
            try:
                with opener.open(ok_req, timeout=3) as resp:
                    status_302 = resp.status
                    cookie_hdr = resp.headers.get("Set-Cookie", "")
            except urllib.error.HTTPError as exc:
                status_302 = exc.code
                cookie_hdr = exc.headers.get("Set-Cookie", "")
                exc.close()
            self.assertEqual(status_302, 302)
            self.assertIn("sid=abc123", cookie_hdr)
            self.assertEqual(seen_xff[-1], "127.0.0.1")  # Header XFF palsu "8.8.8.8" dari klien wajib dibuang!

            # 3) Percobaan SSRF menggunakan path "//evil" atau "@169.254.169.254" wajib ditolak 400
            import http.client
            conn = http.client.HTTPConnection("127.0.0.1", g_port, timeout=3)
            conn.putrequest("GET", "@169.254.169.254/latest/meta-data/")
            conn.putheader("Host", "127.0.0.1")
            conn.endheaders()
            ssrf_resp = conn.getresponse()
            ssrf_resp.read()
            self.assertEqual(ssrf_resp.status, 400)
            conn.close()

            # 4) Brute force ke path yang di-encode (/%6cogin) tetap terdeteksi dan memicu blokir 429
            codes = []
            for _ in range(6):
                bf_req = urllib.request.Request(
                    f"http://127.0.0.1:{g_port}/api/%6cogin",
                    data=b'{"username":"admin","password":"wrong"}',
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with opener.open(bf_req, timeout=3) as resp:
                        codes.append(resp.status)
                        resp.read()
                except urllib.error.HTTPError as exc:
                    codes.append(exc.code)
                    exc.read()
                    exc.close()
            self.assertIn(401, codes)
            self.assertEqual(codes[-1], 429)
        finally:
            guard_srv.shutdown()
            guard_srv.server_close()
            upstream_srv.shutdown()
            upstream_srv.server_close()


if __name__ == "__main__":
    unittest.main()
