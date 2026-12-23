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

from app.auth import generate_totp_code, hash_password, verify_password, verify_totp_code
from app.collectors.inet_cloud import INETCloudCollector
from app.main import app
from app.models import CloudAsset, CloudProvider, FindingStatus, PortScanResult, Severity
from app.qrcode_svg import generate_qr_svg
from app.risk_engine import RiskEngine
from app.scanner import ScopeGuardError, scan_targets_async, validate_targets


def _make_opener() -> urllib.request.OpenerDirector:
    cj = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))


def _req(opener: urllib.request.OpenerDirector, method: str, url: str, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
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

    def test_auth_2fa_rbac_and_scanner_end_to_end(self) -> None:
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
            # 1. Unauthenticated overview must return 401
            st, _ = _req(anon, "GET", f"{base}/api/overview")
            self.assertEqual(st, 401)

            # 2. Dashboard HTML loads cleanly
            st, html = _req(anon, "GET", f"{base}/")
            self.assertEqual(st, 200)
            self.assertIn("CloudPort Sentinel", html)

            # 3. Login as default Admin
            admin = _make_opener()
            st, login_res = _req(admin, "POST", f"{base}/api/auth/login", {"username": "admin", "password": "Admin@2026!"})
            self.assertEqual(st, 200)
            self.assertEqual(login_res["user"]["role"], "ADMIN")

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
            st, step1 = _req(admin, "POST", f"{base}/api/auth/login", {"username": "admin", "password": "Admin@2026!"})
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

            # 6. Admin creates a Viewer user
            st, viewer_user = _req(admin, "POST", f"{base}/api/users", {
                "username": "socviewer",
                "display_name": "SOC Viewer",
                "password": "ViewerPass@2026",
                "role": "VIEWER",
            })
            self.assertEqual(st, 200)
            self.assertEqual(viewer_user["role"], "VIEWER")

            # 7. Login as Viewer -> allowed to READ, forbidden (403) to WRITE
            viewer = _make_opener()
            st, _ = _req(viewer, "POST", f"{base}/api/auth/login", {"username": "socviewer", "password": "ViewerPass@2026"})
            self.assertEqual(st, 200)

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

            # 8. Admin can add Public IP, update scheduler, run live_tcp scan, and delete Viewer
            st, added = _req(admin, "POST", f"{base}/api/targets", {
                "public_ip": "203.154.82.120/30",
                "cloud_provider": "INET Cloud",
                "resource_name": "inet-edge-01",
            })
            self.assertEqual(st, 200)
            self.assertEqual(added["added_count"], 2)

            st, sched = _req(admin, "PUT", f"{base}/api/scheduler", {"enabled": True, "interval_minutes": 30, "mode": "live_tcp"})
            self.assertEqual(st, 200)
            self.assertEqual(sched["interval_minutes"], 30)

            st, live = _req(admin, "POST", f"{base}/api/scans/run", {"mode": "live_tcp", "custom_targets": ["127.0.0.1"], "ports": [port]})
            self.assertEqual(st, 200)
            self.assertIn("127.0.0.1", {f["public_ip"] for f in live["findings"]})

            st, del_u = _req(admin, "DELETE", f"{base}/api/users/{viewer_user['user_id']}")
            self.assertEqual(st, 200)
            self.assertEqual(del_u["deleted"], viewer_user["user_id"])
        finally:
            server.should_exit = True
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
