from __future__ import annotations

from typing import List, Optional

from ..models import CloudAsset
from .base import BaseCloudCollector


class AWSCollector(BaseCloudCollector):
    """Read-Only AWS collector (EC2 Public IPs, Security Groups 0.0.0.0/0, RDS PubliclyAccessible)."""

    provider_name = "AWS"

    def __init__(self, regions: Optional[List[str]] = None, profile: Optional[str] = None) -> None:
        self.regions = regions or ["ap-southeast-7", "ap-southeast-1"]
        self.profile = profile

    def collect_assets(self) -> List[CloudAsset]:
        # Wire boto3.Session(profile_name=self.profile).client("ec2", region_name=region)
        # using Read-Only SecurityAudit permissions when connected to live AWS accounts.
        return []


class GCPCollector(BaseCloudCollector):
    """Read-Only GCP collector (Compute Engine external NAT IPs & VPC firewall rules)."""

    provider_name = "GCP"

    def __init__(self, project_ids: Optional[List[str]] = None) -> None:
        self.project_ids = project_ids or []

    def collect_assets(self) -> List[CloudAsset]:
        # Wire google.cloud.compute_v1.InstancesClient & FirewallsClient with Compute Viewer role.
        return []


class AzureCollector(BaseCloudCollector):
    """Read-Only Azure collector (Public IP Addresses & Network Security Group inbound rules)."""

    provider_name = "Azure"

    def __init__(self, subscription_ids: Optional[List[str]] = None) -> None:
        self.subscription_ids = subscription_ids or []

    def collect_assets(self) -> List[CloudAsset]:
        # Wire azure.mgmt.network.NetworkManagementClient with Reader role.
        return []
