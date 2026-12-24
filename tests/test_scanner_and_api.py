from __future__ import annotations

import asyncio
import http.cookiejar
import json
import socket
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import uvicorn

from datetime import datetime, timezone

from app.alerter import build_alert_payload, filter_alertable_findings, validate_webhook_url
from app.auth import (
    generate_totp_code,
    hash_password,
    validate_password_strength,
    verify_password,
    verify_totp_code,
)
from app.collectors.inet_cloud import INETCloudCollector
from app.main import app
from app.models import AlertConfig, CloudAsset, CloudProvider, FindingStatus, PortFinding, PortScanResult, Severity
from app.qrcode_svg import generate_qr_svg
from app.risk_engine import RiskEngine
from app.scanner import ScopeGuardError, scan_targets_async, validate_targets


def _make_opener() -> urllib.request.OpenerDirector:
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def _req(opener: urllib.request.OpenerDirector, method: str, url: str, payload=None, extra_headers=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    if extra_headers:
        headers.update(extra_headers)
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(request, timeout=5) as resp:
            body = resp.read().decode("utf-8")
            try:
                return resp.status, json.loads(body)
            except json.JSONDecodeError:
                return resp.status, body
    except urllib.error.HTTPError as err:
        body = err.read().decode("utf-8")
        try:
            return err.code, json.loads(body)
        except json.JSONDecodeError:
            return err.code, body


class TestCloudPortSentinel(unittest.TestCase):
    def setUp(self) -> None:
        self.base_dir = Path(__file__).resolve().parent.parent
        self.engine = RiskEngine(
            rules_path=self.base_dir / "config" / "risk_rules.json",
            allowlist_path=self.base_dir / "config" / "allowlist.json",
        )

    def test_password_hash_and_totp_and_qr(self) -> None:
        pw_hash = hash_password("StrongPass@2026")
        self.assertTrue(verify_password("StrongPass@2026", pw_hash))
        self.assertFalse(verify_password("WrongPass", pw_hash))

        # Password complexity policy enforcement
        for weak in ("Short1A", "alllowercase123", "ALLUPPERCASE123", "NoDigitsHere!"):
            with self.assertRaises(ValueError):
                validate_password_strength(weak)
        validate_password_strength("StrongPass2026")

        # RFC 6238 official SHA1 vector
        rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(generate_totp_code(rfc_secret, for_time=59), "287082")
        ok, step = verify_totp_code(rfc_secret, "287082", for_time=59)
        self.assertTrue(ok)
        self.assertEqual(step, 1)
        # Replay protection rejects same step
        ok_replay, _ = verify_totp_code(rfc_secret, "287082", last_used_step=step, for_time=59)
        self.assertFalse(ok_replay)

        svg = generate_qr_svg(f"otpauth://totp/CloudPort:admin?secret={rfc_secret}&issuer=CloudPort")
        self.assertTrue(svg.startswith("<svg") and svg.endswith("</svg>"))

    def test_alerter_ssrf_payloads_and_cooldown_dedup(self) -> None:
        from unittest.mock import patch

        # SSRF protection must block localhost, loopback, private RFC1918, link-local, cloud metadata
        for bad in (
            "http://127.0.0.1:8000/hook",
            "http://localhost/hook",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal-hook",
            "http://192.168.1.20/hook",
            "ftp://hooks.slack.com/services/T00/B00/XXX",
        ):
            with self.assertRaises(ValueError):
                validate_webhook_url(bad)

        # DNS rebinding SSRF protection blocks hostnames resolving to private/metadata IPs
        with patch("app.alerter._resolve_webhook_ips", return_value=["169.254.169.254"]):
            with self.assertRaises(ValueError):
                validate_webhook_url("https://rebind.attacker.example/hook", check_dns=True)
        with patch("app.alerter._resolve_webhook_ips", return_value=["10.20.30.40"]):
            with self.assertRaises(ValueError):
                validate_webhook_url("https://internal-alias.example/hook", check_dns=True)
        with patch("app.alerter._resolve_webhook_ips", return_value=["54.192.10.20"]):
            self.assertEqual(
                validate_webhook_url("https://hooks.slack.com/services/T000/B000/XXXX", check_dns=True),
                "https://hooks.slack.com/services/T000/B000/XXXX",
            )

        good_url = validate_webhook_url("https://hooks.slack.com/services/T000/B000/XXXX")
        self.assertTrue(good_url.startswith("https://"))

        f_crit_new = PortFinding(
            finding_id="F1",
            scan_id="S1",
            cloud_provider="INET Cloud",
            account_or_vdc="vdc-prod",
            region="TH-BKK-IDC3",
            resource_name="redis-01",
            resource_type="INET VM",
            public_ip="203.154.82.41",
            port=6379,
            service="Redis",
            severity=Severity.CRITICAL,
            category="Database",
            status=FindingStatus.OPEN,
            is_new_drift=True,
            owner="secops",
            team="Infra",
            firewall_ref="edge-01",
            description="Open Redis",
            remediation="Close 6379",
        )
        f_med_old = f_crit_new.model_copy(
            update={"finding_id": "F2", "port": 8080, "severity": Severity.MEDIUM, "is_new_drift": False}
        )
        f_crit_recent = f_crit_new.model_copy(update={"finding_id": "F3", "port": 3389})

        cfg = AlertConfig(
            enabled=True,
            channel_type="slack",
            webhook_url=good_url,
            min_severity="HIGH",
            only_new_drift=True,
            cooldown_minutes=60,
        )
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        filtered = filter_alertable_findings(
            cfg,
            [f_crit_new, f_med_old, f_crit_recent],
            recent_alert_keys={"203.154.82.41:3389": now_iso},
        )
        self.assertEqual([f.finding_id for f in filtered], ["F1"])

        slack_p = build_alert_payload("slack", "Test", filtered, "S1")
        teams_p = build_alert_payload("teams", "Test", filtered, "S1")
        gen_p = build_alert_payload("webhook", "Test", filtered, "S1")
        self.assertIn("blocks", slack_p)
        self.assertEqual(teams_p["@type"], "MessageCard")
        self.assertEqual(gen_p["count"], 1)

    def test_domain_dns_lookup_validation(self) -> None:
        from unittest.mock import patch
        from app.main import _resolve_target_input

        # 1. Valid domain resolves to IPv4 and returns normalized domain
        fake_addrinfo = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.154.82.41", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.154.82.42", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.154.82.41", 0)),
        ]
        with patch("app.main.socket.getaddrinfo", return_value=fake_addrinfo):
            ips, dom = _resolve_target_input("Portal.Company.co.th.")
            self.assertEqual(ips, ["203.154.82.41", "203.154.82.42"])
            self.assertEqual(dom, "portal.company.co.th")

            # Also supports pasting full HTTPS URL
            ips2, dom2 = _resolve_target_input("https://api.company.co.th/v1/health")
            self.assertEqual(ips2, ["203.154.82.41", "203.154.82.42"])
            self.assertEqual(dom2, "api.company.co.th")

        # 2. Unresolvable domain MUST be refused
        with patch("app.main.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
            with self.assertRaises(ValueError):
                _resolve_target_input("nonexistent.invalid-domain.co.th")

        # 3. Domain resolving only to loopback MUST be refused
        loopback_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
        with patch("app.main.socket.getaddrinfo", return_value=loopback_info):
            with self.assertRaises(ValueError):
                _resolve_target_input("local.company.co.th")

        # 4. Invalid IP / invalid domain syntax rejected before DNS lookup
        for bad in ("999.999.999.999", "not a domain!", "localhost", "203.154.82.0/99"):
            with self.assertRaises(ValueError):
                _resolve_target_input(bad)

    def test_port_profiles_and_range_parser(self) -> None:
        from app.port_profiles import (
            build_port_profiles,
            compress_ports_to_spec,
            parse_port_spec,
            resolve_scan_ports,
        )

        parsed = parse_port_spec("443, 22, 80, 8000-8003, 80")
        self.assertEqual(parsed, [22, 80, 443, 8000, 8001, 8002, 8003])
        self.assertEqual(compress_ports_to_spec(parsed), "22,80,443,8000-8003")

        for bad in ("", "0", "70000", "8100-8000", "abc", "80-"):
            with self.assertRaises(ValueError):
                parse_port_spec(bad)

        profiles = build_port_profiles(self.engine.get_default_scan_ports())
        self.assertEqual(len(profiles), 7)
        self.assertGreaterEqual(profiles["critical_risk"]["ports_count"], 45)
        self.assertEqual(profiles["well_known_1024"]["ports_count"], 1024)

        # Focused target (<=20 IPs) allows full 1-65535; bulk targets (>20 IPs) enforce 2,000-port safety cap
        ports_small, prof = resolve_scan_ports("custom", "1-5000", None, self.engine.get_default_scan_ports(), target_count=5)
        self.assertEqual(len(ports_small), 5000)
        self.assertEqual(prof, "custom")
        with self.assertRaises(ValueError):
            resolve_scan_ports("custom", "1-5000", None, self.engine.get_default_scan_ports(), target_count=50)

    def test_scope_guard_blocks_loopback_and_outside_cidr(self) -> None:
        with self.assertRaises(ScopeGuardError):
            validate_targets(["127.0.0.1"], allow_loopback=False)
        with self.assertRaises(ScopeGuardError):
            validate_targets(["8.8.8.8"], allowed_cidrs=["203.154.82.0/24"])
        ok = validate_targets(["203.154.82.41"], allowed_cidrs=["203.154.82.0/24"])
        self.assertEqual(ok, ["203.154.82.41"])

    def test_async_tcp_scanner_detects_open_port_and_banner(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        server.listen(1)

        def accept_once() -> None:
            try:
                conn, _ = server.accept()
                conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 TestBanner\r\n")
                conn.close()
            finally:
                server.close()

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()

        results = asyncio.run(
            scan_targets_async(
                ips=["127.0.0.1"],
                ports=[port],
                concurrency=5,
                timeout_sec=1.5,
                allow_loopback=True,
            )
        )
        thread.join(timeout=2)
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0].is_open)
        self.assertEqual(results[0].detected_service, "SSH")

    def test_inet_cloud_csv_collector(self) -> None:
        collector = INETCloudCollector(
            inventory_csv_path=self.base_dir / "config" / "inet_inventory_sample.csv"
        )
        assets = collector.collect_assets()
        self.assertEqual(len(assets), 3)
        self.assertEqual(assets[0].cloud_provider, CloudProvider.INET_CLOUD)

    def test_risk_evaluation_and_drift_detection(self) -> None:
        asset = CloudAsset(
            asset_id="inet-test-01",
            cloud_provider=CloudProvider.INET_CLOUD,
            account_or_vdc="vdc-prod-erp",
            region="TH-BKK-IDC3",
            resource_name="erp-redis-01",
            resource_type="INET VM",
            public_ip="203.154.82.41",
            owner="somchai@company.co.th",
            team="ERP",
            firewall_ref="edge-gw-bkk-01",
        )
        res = PortScanResult(ip="203.154.82.41", port=6379, is_open=True, detected_service="Redis")
        finding = self.engine.evaluate("SCAN-T1", asset, res, previous_open_keys=set())
        self.assertEqual(finding.severity, Severity.CRITICAL)
        self.assertTrue(finding.is_new_drift)

    def test_auth_2fa_rbac_enterprise_and_scanner_end_to_end(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base = f"http://127.0.0.1:{port}"
        anon = _make_opener()
        for _ in range(40):
            try:
                st, _ = _req(anon, "GET", f"{base}/api/health")
                if st == 200:
                    break
            except Exception:
                time.sleep(0.1)

        try:
            # 1. Unauthenticated overview must return 401; public Swagger/OpenAPI docs must be disabled (404)
            st, _ = _req(anon, "GET", f"{base}/api/overview")
            self.assertEqual(st, 401)
            for doc_path in ("/docs", "/redoc", "/openapi.json"):
                st_doc, _ = _req(anon, "GET", f"{base}{doc_path}")
                self.assertEqual(st_doc, 404, f"{doc_path} must be disabled in production")

            # CSRF protection must block cross-site Origin / Sec-Fetch-Site on state-changing requests
            st_csrf1, _ = _req(
                anon,
                "POST",
                f"{base}/api/auth/login",
                {"username": "admin", "password": "Admin@2026!"},
                extra_headers={"Origin": "https://evil.attacker.example"},
            )
            self.assertEqual(st_csrf1, 403)
            st_csrf2, _ = _req(
                anon,
                "POST",
                f"{base}/api/auth/login",
                {"username": "admin", "password": "Admin@2026!"},
                extra_headers={"Sec-Fetch-Site": "cross-site"},
            )
            self.assertEqual(st_csrf2, 403)

            # 2. Dashboard HTML loads cleanly
            st, html = _req(anon, "GET", f"{base}/")
            self.assertEqual(st, 200)
            self.assertIn("CloudPort Sentinel", html)

            # 3. Login as default Admin on 2 sessions -> Hard Gate blocks /api/overview until password changed
            admin = _make_opener()
            admin_other_device = _make_opener()
            st, login_res = _req(admin, "POST", f"{base}/api/auth/login", {"username": "admin", "password": "Admin@2026!"})
            self.assertEqual(st, 200)
            self.assertEqual(login_res["user"]["role"], "ADMIN")
            self.assertTrue(login_res["user"]["must_change_password"])

            st_other, _ = _req(admin_other_device, "POST", f"{base}/api/auth/login", {"username": "admin", "password": "Admin@2026!"})
            self.assertEqual(st_other, 200)

            st_gate, gate_body = _req(admin, "GET", f"{base}/api/overview")
            self.assertEqual(st_gate, 403)
            self.assertEqual(gate_body["detail"]["code"], "PASSWORD_CHANGE_REQUIRED")

            # Weak new password must be rejected (400)
            st_weak, _ = _req(admin, "POST", f"{base}/api/auth/change-password", {
                "current_password": "Admin@2026!",
                "new_password": "weakpassword",
            })
            self.assertEqual(st_weak, 400)

            # Change default password -> unlocks Hard Gate, rotates current session, and revokes other devices
            st_cp, cp_res = _req(admin, "POST", f"{base}/api/auth/change-password", {
                "current_password": "Admin@2026!",
                "new_password": "NewAdmin@2026!",
            })
            self.assertEqual(st_cp, 200)
            self.assertFalse(cp_res["user"]["must_change_password"])
            self.assertTrue(cp_res.get("token"))

            # Other device session must now be revoked (401)
            st_revoked, _ = _req(admin_other_device, "GET", f"{base}/api/auth/me")
            self.assertEqual(st_revoked, 401)

            st_ov0, _ = _req(admin, "GET", f"{base}/api/overview")
            self.assertEqual(st_ov0, 200)

            # Trying to enable global 2FA before Admin has 2FA enabled must be rejected (prevents self-lockout)
            st_selflock, _ = _req(admin, "PUT", f"{base}/api/security/policy", {
                "enforce_password_change": True,
                "enforce_2fa_all": True,
                "retention_days": 90,
            })
            self.assertEqual(st_selflock, 400)

            # 4. Enable 2FA for Admin using real TOTP code
            st, setup = _req(admin, "POST", f"{base}/api/auth/2fa/setup")
            self.assertEqual(st, 200)
            self.assertIn("<svg", setup["qr_svg"])
            secret = setup["secret"]

            code_now = generate_totp_code(secret)
            st, en = _req(admin, "POST", f"{base}/api/auth/2fa/enable", {"code": code_now})
            self.assertEqual(st, 200)
            self.assertTrue(en["user"]["totp_enabled"])

            # 5. Logout and re-login triggers 2fa_required -> verify with next/valid code
            _req(admin, "POST", f"{base}/api/auth/logout")
            st, step1 = _req(admin, "POST", f"{base}/api/auth/login", {"username": "admin", "password": "NewAdmin@2026!"})
            self.assertEqual(st, 200)
            self.assertEqual(step1["status"], "2fa_required")
            mfa_token = step1["mfa_token"]

            # Replayed code (same step) must fail, step+1 succeeds
            st_rep, _ = _req(admin, "POST", f"{base}/api/auth/verify-2fa", {"mfa_token": mfa_token, "code": code_now})
            self.assertEqual(st_rep, 401)
            next_code = generate_totp_code(secret, step_offset=1)
            st_ok, step2 = _req(admin, "POST", f"{base}/api/auth/verify-2fa", {"mfa_token": mfa_token, "code": next_code})
            self.assertEqual(st_ok, 200)
            self.assertEqual(step2["user"]["username"], "admin")

            # Now Admin can enable global enforce_2fa_all policy
            st_pol, pol_res = _req(admin, "PUT", f"{base}/api/security/policy", {
                "enforce_password_change": True,
                "enforce_2fa_all": True,
                "retention_days": 90,
            })
            self.assertEqual(st_pol, 200)
            self.assertTrue(pol_res["enforce_2fa_all"])

            # 6. Admin creates a Viewer user
            st, viewer_user = _req(admin, "POST", f"{base}/api/users", {
                "username": "socviewer",
                "display_name": "SOC Viewer",
                "password": "ViewerPass@2026",
                "role": "VIEWER",
            })
            self.assertEqual(st, 200)
            self.assertEqual(viewer_user["role"], "VIEWER")

            # 7. Login as Viewer -> hits PASSWORD_CHANGE_REQUIRED -> then 2FA_REQUIRED -> then allowed READ, forbidden WRITE
            viewer = _make_opener()
            st, _ = _req(viewer, "POST", f"{base}/api/auth/login", {"username": "socviewer", "password": "ViewerPass@2026"})
            self.assertEqual(st, 200)

            st_v1, v1_body = _req(viewer, "GET", f"{base}/api/overview")
            self.assertEqual(st_v1, 403)
            self.assertEqual(v1_body["detail"]["code"], "PASSWORD_CHANGE_REQUIRED")

            st_vcp, _ = _req(viewer, "POST", f"{base}/api/auth/change-password", {
                "current_password": "ViewerPass@2026",
                "new_password": "ViewerNew@2026!",
            })
            self.assertEqual(st_vcp, 200)

            st_v2, v2_body = _req(viewer, "GET", f"{base}/api/overview")
            self.assertEqual(st_v2, 403)
            self.assertEqual(v2_body["detail"]["code"], "2FA_REQUIRED")

            st_vsetup, vsetup = _req(viewer, "POST", f"{base}/api/auth/2fa/setup")
            self.assertEqual(st_vsetup, 200)
            st_ven, _ = _req(viewer, "POST", f"{base}/api/auth/2fa/enable", {"code": generate_totp_code(vsetup["secret"])})
            self.assertEqual(st_ven, 200)

            st, ov = _req(viewer, "GET", f"{base}/api/overview")
            self.assertEqual(st, 200)
            self.assertGreater(len(ov["findings"]), 5)
            self.assertNotIn("users", ov)

            st_forb_users, _ = _req(viewer, "GET", f"{base}/api/users")
            self.assertEqual(st_forb_users, 403)
            st_forb_target, _ = _req(viewer, "POST", f"{base}/api/targets", {"public_ip": "203.154.82.99"})
            self.assertEqual(st_forb_target, 403)
            st_forb_scan, _ = _req(viewer, "POST", f"{base}/api/scans/run", {"mode": "demo", "providers": ["INET Cloud"]})
            self.assertEqual(st_forb_scan, 403)
            st_forb_audit, _ = _req(viewer, "GET", f"{base}/api/audit/logs")
            self.assertEqual(st_forb_audit, 403)

            # 8. Hard Scope Allowlist blocks out-of-scope IPs and records SCOPE_BLOCKED in Audit Log
            st_sc, sc_res = _req(admin, "PUT", f"{base}/api/security/scope", {
                "enforce": True,
                "allowed_cidrs": ["203.154.82.0/24", "10.200.0.0/16", "127.0.0.1/32"],
                "blocked_cidrs": ["203.154.82.250/32"],
            })
            self.assertEqual(st_sc, 200)
            self.assertTrue(sc_res["enforce"])

            st_oos, _ = _req(admin, "POST", f"{base}/api/targets", {
                "public_ip": "8.8.8.8",
                "cloud_provider": "INET Cloud",
            })
            self.assertEqual(st_oos, 400)

            st_blk, _ = _req(admin, "POST", f"{base}/api/targets", {
                "public_ip": "203.154.82.250",
                "cloud_provider": "INET Cloud",
            })
            self.assertEqual(st_blk, 400)

            # 9. Admin can add in-scope Public IP, resolvable Domain Name (and reject unresolvable Domain), update scheduler, alert config, run live_tcp scan, and delete Viewer
            st, added = _req(admin, "POST", f"{base}/api/targets", {
                "public_ip": "203.154.82.120/30",
                "cloud_provider": "INET Cloud",
                "resource_name": "inet-edge-01",
            })
            self.assertEqual(st, 200)
            self.assertEqual(added["added_count"], 2)

            from unittest.mock import patch
            with patch("app.main._dns_lookup_ipv4", return_value=["203.154.82.77"]):
                st_dom, dom_res = _req(admin, "POST", f"{base}/api/targets", {
                    "public_ip": "portal.inet-demo.co.th",
                    "cloud_provider": "INET Cloud",
                })
            self.assertEqual(st_dom, 200)
            self.assertEqual(dom_res["resolved_domain"], "portal.inet-demo.co.th")
            self.assertEqual(dom_res["resolved_ips"], ["203.154.82.77"])
            self.assertEqual(dom_res["targets"][0]["resource_name"], "portal.inet-demo.co.th")

            with patch(
                "app.main._dns_lookup_ipv4",
                side_effect=ValueError("ไม่สามารถ DNS lookup โดเมน 'does-not-exist.inet-demo.co.th' เป็น IP ได้ — ปฏิเสธการลงทะเบียน"),
            ):
                st_bad_dom, bad_dom_res = _req(admin, "POST", f"{base}/api/targets", {
                    "public_ip": "does-not-exist.inet-demo.co.th",
                    "cloud_provider": "INET Cloud",
                })
            self.assertEqual(st_bad_dom, 400)
            self.assertIn("DNS lookup", bad_dom_res["detail"])

            st, sched = _req(admin, "PUT", f"{base}/api/scheduler", {"enabled": True, "interval_minutes": 30, "mode": "live_tcp"})
            self.assertEqual(st, 200)
            self.assertEqual(sched["interval_minutes"], 30)

            # Alert config rejects SSRF URL and accepts valid HTTPS webhook
            st_bad_hook, _ = _req(admin, "PUT", f"{base}/api/alerts/config", {
                "enabled": True,
                "channel_type": "slack",
                "webhook_url": "http://127.0.0.1:9999/steal",
                "min_severity": "HIGH",
                "only_new_drift": True,
                "cooldown_minutes": 60,
            })
            self.assertEqual(st_bad_hook, 400)

            st_ok_hook, hook_res = _req(admin, "PUT", f"{base}/api/alerts/config", {
                "enabled": False,
                "channel_type": "teams",
                "webhook_url": "https://example.webhook.office.com/webhookb2/test",
                "min_severity": "CRITICAL",
                "only_new_drift": True,
                "cooldown_minutes": 30,
            })
            self.assertEqual(st_ok_hook, 200)
            self.assertEqual(hook_res["channel_type"], "teams")

            st, live = _req(admin, "POST", f"{base}/api/scans/run", {"mode": "live_tcp", "custom_targets": ["127.0.0.1"], "ports": [port]})
            self.assertEqual(st, 200)
            self.assertIn("127.0.0.1", {f["public_ip"] for f in live["findings"]})

            st, del_u = _req(admin, "DELETE", f"{base}/api/users/{viewer_user['user_id']}")
            self.assertEqual(st, 200)
            self.assertEqual(del_u["deleted"], viewer_user["user_id"])

            # 10. High-Scale test: Import /18 (16,382 IPs) in one batch, verify fast pagination & overview
            t0 = time.perf_counter()
            st, big = _req(admin, "POST", f"{base}/api/targets", {
                "public_ip": "10.200.0.0/18",
                "cloud_provider": "INET Cloud",
                "tier": "STANDARD",
                "resource_name": "inet-16k-block",
            })
            elapsed = time.perf_counter() - t0
            self.assertEqual(st, 200)
            self.assertEqual(big["added_count"], 16382)
            self.assertLess(elapsed, 5.0, f"Batch insert 16k IPs took too long: {elapsed:.2f}s")

            # Paginated targets query stays fast and bounded
            st, pg = _req(admin, "GET", f"{base}/api/targets/page?page=2&page_size=50&provider=INET%20Cloud")
            self.assertEqual(st, 200)
            self.assertEqual(len(pg["items"]), 50)
            self.assertGreaterEqual(pg["total"], 16382)

            # Overview stays fast & returns pre-aggregated stats + recent_jobs + enterprise configs
            st, ov_big = _req(admin, "GET", f"{base}/api/overview")
            self.assertEqual(st, 200)
            self.assertGreaterEqual(ov_big["stats"]["total_targets"], 16382)
            self.assertLessEqual(len(ov_big["targets"]), 50)
            self.assertIn("recent_jobs", ov_big)
            self.assertIn("scope_policy", ov_big)
            self.assertIn("security_policy", ov_big)

            # Port profiles API & Custom Port Range scan validation
            st_pp, pp_list = _req(admin, "GET", f"{base}/api/port-profiles")
            self.assertEqual(st_pp, 200)
            self.assertEqual(len(pp_list), 7)

            st_bad_sched, _ = _req(admin, "PUT", f"{base}/api/scheduler", {
                "enabled": True,
                "interval_minutes": 30,
                "mode": "live_tcp",
                "port_profile": "custom",
                "custom_ports": "99999",
            })
            self.assertEqual(st_bad_sched, 400)

            st_ok_sched, ok_sched = _req(admin, "PUT", f"{base}/api/scheduler", {
                "enabled": True,
                "interval_minutes": 30,
                "mode": "live_tcp",
                "port_profile": "custom",
                "custom_ports": "22,80,443,8000-8002",
            })
            self.assertEqual(st_ok_sched, 200)
            self.assertEqual(ok_sched["port_profile"], "custom")

            # Background async_job scan with custom port range + status polling + Scan History
            st, bg = _req(admin, "POST", f"{base}/api/scans/run", {
                "mode": "live_tcp",
                "custom_targets": ["127.0.0.1"],
                "port_profile": "custom",
                "custom_ports": f"{port}-{min(65535, port + 2)}",
                "async_job": True,
            })
            self.assertEqual(st, 200)
            self.assertEqual(bg["status"], "started")
            self.assertEqual(bg["job"]["port_profile"], "custom")
            self.assertEqual(bg["job"]["ports_count"], min(65535, port + 2) - port + 1)
            job_id = bg["job"]["job_id"]

            final_job = None
            for _ in range(30):
                st, job_state = _req(admin, "GET", f"{base}/api/scans/jobs/{job_id}")
                self.assertEqual(st, 200)
                if job_state["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
                    final_job = job_state
                    break
                time.sleep(0.1)
            self.assertIsNotNone(final_job)
            self.assertEqual(final_job["status"], "COMPLETED")

            st_hist, hist = _req(admin, "GET", f"{base}/api/scans/jobs/history?limit=10")
            self.assertEqual(st_hist, 200)
            self.assertGreaterEqual(len(hist), 2)
            self.assertEqual(hist[0]["job_id"], job_id)

            # 11. DB Auto-Retention Cleanup + Immutable Audit Logs & CSV Export
            st_cln, cln = _req(admin, "POST", f"{base}/api/system/cleanup")
            self.assertEqual(st_cln, 200)
            self.assertIn("db_size_kb", cln)

            st_aud, aud = _req(admin, "GET", f"{base}/api/audit/logs?page=1&page_size=50&action=SCOPE_BLOCKED")
            self.assertEqual(st_aud, 200)
            self.assertGreaterEqual(aud["total"], 2)

            st_csv, csv_body = _req(admin, "GET", f"{base}/api/audit/export.csv")
            self.assertEqual(st_csv, 200)
            self.assertIn("SCOPE_BLOCKED", csv_body)
            self.assertIn("PASSWORD_CHANGED", csv_body)

            # Bearer token auth (without cookies) works cleanly for iPad Safari / API clients
            bearer_req = urllib.request.Request(
                f"{base}/api/auth/me",
                headers={"Authorization": f"Bearer {step2['token']}"},
            )
            with urllib.request.urlopen(bearer_req, timeout=3) as resp:
                me = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(me["username"], "admin")
        finally:
            server.should_exit = True
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
