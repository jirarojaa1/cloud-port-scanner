from __future__ import annotations

import asyncio
import socket
import tempfile
import threading
import unittest
from pathlib import Path

import json
import time
import urllib.request

import uvicorn

from app.collectors.inet_cloud import INETCloudCollector
from app.main import app, storage
from app.models import CloudAsset, CloudProvider, FindingStatus, PortScanResult, Severity
from app.risk_engine import RiskEngine
from app.scanner import ScopeGuardError, scan_targets_async, validate_targets


class TestCloudPortSentinel(unittest.TestCase):
    def setUp(self) -> None:
        self.base_dir = Path(__file__).resolve().parent.parent
        self.engine = RiskEngine(
            rules_path=self.base_dir / "config" / "risk_rules.json",
            allowlist_path=self.base_dir / "config" / "allowlist.json",
        )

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
        self.assertEqual(results[0].port, port)
        self.assertIn("OpenSSH_9.6p1", results[0].banner)
        self.assertEqual(results[0].detected_service, "SSH")

    def test_inet_cloud_csv_collector(self) -> None:
        collector = INETCloudCollector(
            inventory_csv_path=self.base_dir / "config" / "inet_inventory_sample.csv"
        )
        assets = collector.collect_assets()
        self.assertEqual(len(assets), 3)
        self.assertEqual(assets[0].cloud_provider, CloudProvider.INET_CLOUD)
        self.assertEqual(assets[0].region, "TH-BKK-IDC3")
        self.assertEqual(assets[0].public_ip, "203.154.82.41")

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
        self.assertIn("INET Cloud", finding.remediation_cli)

        drift = self.engine.compute_drift("SCAN-T1", [], [finding])
        self.assertEqual(len(drift), 1)
        self.assertEqual(drift[0].event_type, "PORT_OPENED")

    def test_fastapi_endpoints_end_to_end(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base = f"http://127.0.0.1:{port}"
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"{base}/api/rules", timeout=1) as resp:
                    if resp.status == 200:
                        break
            except Exception:
                time.sleep(0.1)

        try:
            # 1. Dashboard HTML served cleanly
            with urllib.request.urlopen(f"{base}/", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
                self.assertIn("CloudPort Sentinel", html)

            # 2. Overview returns seeded INET Cloud + AWS + GCP + Azure findings
            with urllib.request.urlopen(f"{base}/api/overview", timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertGreater(len(data["findings"]), 5)
                providers = {f["cloud_provider"] for f in data["findings"]}
                self.assertIn("INET Cloud", providers)
                self.assertIn("AWS", providers)

            # 3. Filter by INET Cloud
            with urllib.request.urlopen(f"{base}/api/findings?provider=INET%20Cloud", timeout=3) as resp:
                inet_only = json.loads(resp.read().decode("utf-8"))
                self.assertGreater(len(inet_only), 0)
                self.assertTrue(all(f["cloud_provider"] == "INET Cloud" for f in inet_only))

            # 4. Trigger a demo scan for INET Cloud
            req = urllib.request.Request(
                f"{base}/api/scans/run",
                data=json.dumps({"providers": ["INET Cloud"], "mode": "demo"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=3) as resp:
                scan_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(scan_data["summary"]["providers"], ["INET Cloud"])

            # 5. Mark first finding resolved
            fid = scan_data["findings"][0]["finding_id"]
            patch_req = urllib.request.Request(
                f"{base}/api/findings/{fid}/status",
                data=json.dumps({"status": FindingStatus.RESOLVED.value}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PATCH",
            )
            with urllib.request.urlopen(patch_req, timeout=3) as resp:
                patched = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(patched["status"], "RESOLVED")

            # 6. Add a custom Public IP target (and CIDR expansion)
            add_req = urllib.request.Request(
                f"{base}/api/targets",
                data=json.dumps({
                    "public_ip": "203.154.82.120/30",
                    "cloud_provider": "INET Cloud",
                    "resource_name": "inet-new-edge",
                    "owner": "admin@company.co.th",
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(add_req, timeout=3) as resp:
                added = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(added["added_count"], 2)  # /30 has 2 usable host IPs

            # 7. Bulk import targets
            bulk_req = urllib.request.Request(
                f"{base}/api/targets/bulk",
                data=json.dumps({
                    "lines": "203.154.82.201,erp-gw-1,dev@company.co.th,INET Cloud\n203.154.82.202"
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(bulk_req, timeout=3) as resp:
                bulk_res = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(bulk_res["added_count"], 2)

            # 8. Delete one target
            del_id = added["targets"][0]["asset_id"]
            del_req = urllib.request.Request(f"{base}/api/targets/{del_id}", method="DELETE")
            with urllib.request.urlopen(del_req, timeout=3) as resp:
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["deleted"], del_id)

            # 9. Update Auto-Scan Polling Scheduler interval to 30 minutes
            sched_req = urllib.request.Request(
                f"{base}/api/scheduler",
                data=json.dumps({"enabled": True, "interval_minutes": 30, "mode": "live_tcp"}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="PUT",
            )
            with urllib.request.urlopen(sched_req, timeout=3) as resp:
                sched = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(sched["enabled"])
                self.assertEqual(sched["interval_minutes"], 30)
                self.assertIsNotNone(sched["next_run_at"])

            # 10. Single-IP live_tcp scan against localhost preserves other IPs' findings
            live_req = urllib.request.Request(
                f"{base}/api/scans/run",
                data=json.dumps({"mode": "live_tcp", "custom_targets": ["127.0.0.1"], "ports": [port]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(live_req, timeout=5) as resp:
                live_res = json.loads(resp.read().decode("utf-8"))
                ips_in_findings = {f["public_ip"] for f in live_res["findings"]}
                self.assertIn("127.0.0.1", ips_in_findings)
                self.assertGreater(len(ips_in_findings), 1)
        finally:
            server.should_exit = True
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
