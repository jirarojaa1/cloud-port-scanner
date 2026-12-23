from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import (
    AllowlistEntry,
    CloudAsset,
    DriftEvent,
    FindingStatus,
    PortFinding,
    PortScanResult,
    RiskRule,
    Severity,
)


SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 12,
    Severity.MEDIUM: 5,
    Severity.LOW: 1,
}


class RiskEngine:
    def __init__(self, rules_path: Path, allowlist_path: Path) -> None:
        self.rules_path = rules_path
        self.allowlist_path = allowlist_path
        self.rules_by_port: Dict[int, RiskRule] = {}
        self.default_unknown_severity: Severity = Severity.MEDIUM
        self.allowlist: List[AllowlistEntry] = []
        self.reload()

    def reload(self) -> None:
        raw_rules = json.loads(self.rules_path.read_text(encoding="utf-8"))
        self.default_unknown_severity = Severity(raw_rules.get("default_unknown_port_severity", "MEDIUM"))
        self.rules_by_port = {
            int(r["port"]): RiskRule(**r) for r in raw_rules.get("rules", [])
        }
        if self.allowlist_path.exists():
            raw_allow = json.loads(self.allowlist_path.read_text(encoding="utf-8"))
            self.allowlist = [AllowlistEntry(**e) for e in raw_allow.get("entries", [])]
        else:
            self.allowlist = []

    def get_default_scan_ports(self) -> List[int]:
        return sorted(self.rules_by_port.keys())

    def is_allowlisted(self, ip: str, port: int) -> Optional[AllowlistEntry]:
        for entry in self.allowlist:
            if entry.ip == ip and entry.port == port:
                return entry
        return None

    def build_remediation_cli(self, asset: CloudAsset, port: int) -> str:
        provider = asset.cloud_provider.value
        if provider == "INET Cloud":
            return (
                f"# INET Cloud (VMware Cloud Director / NSX-T Edge Gateway)\n"
                f"# 1. Open INET Cloud Portal -> VDC '{asset.account_or_vdc}' -> Edge Gateway '{asset.firewall_ref}'\n"
                f"# 2. Disable/Restrict Firewall or DNAT rule for {asset.public_ip}:{port}/tcp from {asset.exposed_rule_cidr}\n"
                f"# 3. Replace source 'ANY (0.0.0.0/0)' with Corporate VPN CIDR"
            )
        if provider == "AWS":
            return (
                f"aws ec2 revoke-security-group-ingress \\\n"
                f"  --region {asset.region} \\\n"
                f"  --group-id {asset.firewall_ref} \\\n"
                f"  --protocol tcp --port {port} --cidr {asset.exposed_rule_cidr}"
            )
        if provider == "GCP":
            return (
                f"gcloud compute firewall-rules update {asset.firewall_ref} \\\n"
                f"  --project={asset.account_or_vdc} \\\n"
                f"  --source-ranges=10.0.0.0/8"
            )
        if provider == "Azure":
            return (
                f"az network nsg rule update \\\n"
                f"  --resource-group {asset.account_or_vdc} \\\n"
                f"  --nsg-name {asset.firewall_ref} \\\n"
                f"  --name allow-tcp-{port} --access Deny"
            )
        return f"# Restrict inbound TCP/{port} on {asset.firewall_ref} for {asset.public_ip}"

    def evaluate(
        self,
        scan_id: str,
        asset: CloudAsset,
        scan_result: PortScanResult,
        previous_open_keys: Optional[set] = None,
    ) -> PortFinding:
        rule = self.rules_by_port.get(scan_result.port)
        if rule:
            service = scan_result.detected_service or rule.service
            severity = rule.severity
            category = rule.category
            description = rule.description
            remediation = rule.remediation
        else:
            service = scan_result.detected_service or f"tcp/{scan_result.port}"
            severity = self.default_unknown_severity
            category = "Unclassified Service"
            description = f"Non-standard port {scan_result.port} is reachable from the public internet."
            remediation = "Verify business owner and close public access if not required."

        allow_entry = self.is_allowlisted(asset.public_ip, scan_result.port)
        status = FindingStatus.ALLOWLISTED if allow_entry else FindingStatus.OPEN
        key = (asset.public_ip, scan_result.port)
        is_new_drift = bool(previous_open_keys is not None and key not in previous_open_keys and status == FindingStatus.OPEN)

        fid = hashlib.sha1(f"{asset.public_ip}:{scan_result.port}:{asset.asset_id}".encode()).hexdigest()[:12]
        return PortFinding(
            finding_id=f"FND-{fid.upper()}",
            scan_id=scan_id,
            cloud_provider=asset.cloud_provider.value,
            account_or_vdc=asset.account_or_vdc,
            region=asset.region,
            resource_name=asset.resource_name,
            resource_type=asset.resource_type,
            public_ip=asset.public_ip,
            port=scan_result.port,
            protocol=scan_result.protocol,
            service=service,
            banner=scan_result.banner,
            severity=severity,
            category=category,
            status=status,
            is_new_drift=is_new_drift,
            owner=asset.owner,
            team=asset.team,
            firewall_ref=asset.firewall_ref,
            exposed_rule_cidr=asset.exposed_rule_cidr,
            changed_by=asset.changed_by or asset.owner,
            changed_at=asset.changed_at or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            description=description,
            remediation=remediation,
            remediation_cli=self.build_remediation_cli(asset, scan_result.port),
        )

    @staticmethod
    def compute_drift(
        scan_id: str,
        previous_findings: List[PortFinding],
        current_findings: List[PortFinding],
    ) -> List[DriftEvent]:
        prev_map = {(f.public_ip, f.port): f for f in previous_findings if f.status == FindingStatus.OPEN}
        curr_map = {(f.public_ip, f.port): f for f in current_findings if f.status == FindingStatus.OPEN}
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        events: List[DriftEvent] = []

        for key, finding in curr_map.items():
            if key not in prev_map:
                eid = hashlib.sha1(f"open:{scan_id}:{key}".encode()).hexdigest()[:10]
                events.append(
                    DriftEvent(
                        event_id=f"DRF-{eid.upper()}",
                        scan_id=scan_id,
                        event_type="PORT_OPENED",
                        cloud_provider=finding.cloud_provider,
                        resource_name=finding.resource_name,
                        public_ip=finding.public_ip,
                        port=finding.port,
                        service=finding.service,
                        severity=finding.severity,
                        actor=finding.changed_by,
                        owner=finding.owner,
                        summary=f"พบพอร์ตเปิดใหม่ {finding.public_ip}:{finding.port} ({finding.service}) ผ่าน {finding.firewall_ref}",
                        timestamp=now,
                    )
                )

        for key, old_finding in prev_map.items():
            if key not in curr_map:
                eid = hashlib.sha1(f"close:{scan_id}:{key}".encode()).hexdigest()[:10]
                events.append(
                    DriftEvent(
                        event_id=f"DRF-{eid.upper()}",
                        scan_id=scan_id,
                        event_type="PORT_CLOSED",
                        cloud_provider=old_finding.cloud_provider,
                        resource_name=old_finding.resource_name,
                        public_ip=old_finding.public_ip,
                        port=old_finding.port,
                        service=old_finding.service,
                        severity=old_finding.severity,
                        actor=old_finding.owner,
                        owner=old_finding.owner,
                        summary=f"ปิดพอร์ตแล้ว {old_finding.public_ip}:{old_finding.port} ({old_finding.service})",
                        timestamp=now,
                    )
                )
        return events

    @staticmethod
    def calculate_exposure_score(findings: List[PortFinding]) -> int:
        """Return a 0-100 posture score (100 = cleanest, lower = higher exposure risk)."""
        penalty = 0
        for f in findings:
            if f.status == FindingStatus.OPEN:
                penalty += SEVERITY_WEIGHTS.get(f.severity, 3)
        return max(0, 100 - min(penalty, 100))
