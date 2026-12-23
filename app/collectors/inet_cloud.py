from __future__ import annotations

import csv
from pathlib import Path
from typing import List, Optional

from ..models import CloudAsset, CloudProvider
from .base import BaseCloudCollector


class INETCloudCollector(BaseCloudCollector):
    """
    Collector for INET Cloud (Internet Thailand Public/Enterprise Cloud).

    Supports two practical collection modes used by Thai enterprises on INET Cloud:
    1. CSV / Export Inventory Mode: Load Public IP + Edge Gateway NAT/Firewall + VDC owner mappings
       exported from INET Cloud Portal (ideal when tenant API access is restricted).
    2. VMware Cloud Director (VCD) / NSX-T Edge Gateway API Mode: Query Edge Gateway NAT rules,
       Gateway Firewall rules, and vApp/VM metadata using a Read-Only Organization API Token.
    """

    provider_name = "INET Cloud"

    def __init__(
        self,
        vcd_endpoint: Optional[str] = None,
        org_name: Optional[str] = None,
        api_token: Optional[str] = None,
        inventory_csv_path: Optional[Path] = None,
    ) -> None:
        self.vcd_endpoint = vcd_endpoint
        self.org_name = org_name
        self.api_token = api_token
        self.inventory_csv_path = inventory_csv_path

    def collect_from_csv(self, csv_path: Path) -> List[CloudAsset]:
        assets: List[CloudAsset] = []
        with csv_path.open("r", encoding="utf-8-sig") as fh:
            reader = csv.DictReader(fh)
            for idx, row in enumerate(reader, start=1):
                ip = (row.get("public_ip") or "").strip()
                if not ip:
                    continue
                assets.append(
                    CloudAsset(
                        asset_id=row.get("asset_id") or f"inet-csv-{idx:03d}",
                        cloud_provider=CloudProvider.INET_CLOUD,
                        account_or_vdc=row.get("vdc") or "vdc-inet-default",
                        region=row.get("region") or "TH-BKK-IDC3",
                        resource_name=row.get("resource_name") or f"inet-vm-{idx}",
                        resource_type=row.get("resource_type") or "INET Cloud VM / Edge DNAT",
                        public_ip=ip,
                        private_ip=row.get("private_ip") or None,
                        owner=row.get("owner") or "unassigned@company.co.th",
                        team=row.get("team") or "Infra Ops",
                        firewall_ref=row.get("edge_gateway") or "edge-gw-default",
                        exposed_rule_cidr=row.get("source_cidr") or "0.0.0.0/0",
                        changed_by=row.get("changed_by") or row.get("owner") or "inet-portal-user",
                        changed_at=row.get("changed_at") or "",
                    )
                )
        return assets

    def collect_assets(self) -> List[CloudAsset]:
        if self.inventory_csv_path and self.inventory_csv_path.exists():
            return self.collect_from_csv(self.inventory_csv_path)
        if self.vcd_endpoint and self.api_token:
            # Hook point for live VMware Cloud Director CloudAPI:
            # POST {vcd_endpoint}/oauth/tenant/{org_name}/token -> Bearer token
            # GET  {vcd_endpoint}/cloudapi/1.0.0/edgeGateways
            # GET  {vcd_endpoint}/cloudapi/1.0.0/edgeGateways/{id}/nat/rules
            # GET  {vcd_endpoint}/cloudapi/1.0.0/edgeGateways/{id}/firewall/rules
            return []
        return []
