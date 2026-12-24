from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(str, Enum):
    OPEN = "OPEN"
    ALLOWLISTED = "ALLOWLISTED"
    RESOLVED = "RESOLVED"


class CloudProvider(str, Enum):
    INET_CLOUD = "INET Cloud"
    AWS = "AWS"
    GCP = "GCP"
    AZURE = "Azure"
    CUSTOM = "Custom"


class CloudAsset(BaseModel):
    asset_id: str
    cloud_provider: CloudProvider
    account_or_vdc: str
    region: str
    resource_name: str
    resource_type: str
    public_ip: str
    private_ip: Optional[str] = None
    owner: str
    team: str
    firewall_ref: str
    exposed_rule_cidr: str = "0.0.0.0/0"
    changed_by: Optional[str] = None
    changed_at: Optional[str] = None
    tier: str = "STANDARD"  # CRITICAL or STANDARD
    tags: Dict[str, str] = Field(default_factory=dict)


class RiskRule(BaseModel):
    port: int
    protocol: str = "tcp"
    service: str
    severity: Severity
    category: str
    description: str
    remediation: str


class AllowlistEntry(BaseModel):
    id: str
    ip: str
    port: int
    cloud_provider: str = "All"
    reason: str
    approved_by: str
    expires_at: str


class PortScanResult(BaseModel):
    ip: str
    port: int
    protocol: str = "tcp"
    is_open: bool
    latency_ms: float = 0.0
    banner: str = ""
    detected_service: str = ""


class PortFinding(BaseModel):
    finding_id: str
    scan_id: str
    cloud_provider: str
    account_or_vdc: str
    region: str
    resource_name: str
    resource_type: str
    public_ip: str
    port: int
    protocol: str = "tcp"
    service: str
    banner: str = ""
    severity: Severity
    category: str
    status: FindingStatus = FindingStatus.OPEN
    is_new_drift: bool = False
    owner: str
    team: str
    firewall_ref: str
    exposed_rule_cidr: str = "0.0.0.0/0"
    changed_by: str = "Unknown"
    changed_at: str = ""
    description: str
    remediation: str
    remediation_cli: str = ""
    detected_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"))


class DriftEvent(BaseModel):
    event_id: str
    scan_id: str
    event_type: str
    cloud_provider: str
    resource_name: str
    public_ip: str
    port: int
    service: str
    severity: Severity
    actor: str
    owner: str
    summary: str
    timestamp: str


class ScanRequest(BaseModel):
    providers: List[str] = Field(default_factory=lambda: ["INET Cloud", "AWS", "GCP", "Azure", "Custom"])
    custom_targets: List[str] = Field(default_factory=list)
    ports: Optional[List[int]] = None
    port_profile: str = "critical_risk"
    custom_ports: str = ""
    mode: str = "demo"  # "demo" or "live_tcp"
    target_tier: str = "ALL"  # "ALL", "CRITICAL", "STANDARD"
    rate_limit_concurrency: int = 200
    rate_pps: int = 1500
    chunk_size: int = 1000
    timeout_sec: float = 1.2
    async_job: bool = False


class ScanSummary(BaseModel):
    scan_id: str
    started_at: str
    completed_at: str
    mode: str
    providers: List[str]
    assets_scanned: int
    open_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    new_drift_count: int
    exposure_score: int


class ScanJobStatus(BaseModel):
    job_id: str
    status: str  # QUEUED, RUNNING, COMPLETED, CANCELLED, FAILED
    stage: str = "INITIALIZING"
    mode: str = "live_tcp"
    engine_used: str = "async_chunked_pool"
    providers: List[str] = Field(default_factory=list)
    target_tier: str = "ALL"
    port_profile: str = "critical_risk"
    ports_count: int = 0
    total_targets: int = 0
    processed_targets: int = 0
    open_ports_found: int = 0
    rate_pps: int = 1500
    started_at: str
    completed_at: Optional[str] = None
    scan_id: Optional[str] = None
    error: Optional[str] = None


class CreateTargetRequest(BaseModel):
    public_ip: str
    cloud_provider: CloudProvider = CloudProvider.INET_CLOUD
    account_or_vdc: str = "vdc-default"
    region: str = "TH-BKK-IDC3"
    resource_name: str = ""
    resource_type: str = "Public Endpoint"
    owner: str = "unassigned@company.co.th"
    team: str = "Infra Ops"
    firewall_ref: str = "edge-gw-default"
    tier: str = "STANDARD"


class BulkTargetsRequest(BaseModel):
    lines: str
    default_provider: CloudProvider = CloudProvider.INET_CLOUD
    default_owner: str = "unassigned@company.co.th"
    default_team: str = "Infra Ops"
    default_region: str = "TH-BKK-IDC3"
    default_tier: str = "STANDARD"


class SchedulerConfig(BaseModel):
    enabled: bool = True
    interval_minutes: int = Field(default=60, ge=5, le=1440)
    mode: str = "live_tcp"
    target_tier: str = "ALL"  # ALL or CRITICAL
    port_profile: str = "critical_risk"
    custom_ports: str = ""
    rate_pps: int = Field(default=1500, ge=100, le=20000)
    concurrency: int = Field(default=200, ge=10, le=500)
    timeout_sec: float = Field(default=1.2, ge=0.3, le=5.0)
    chunk_size: int = Field(default=1000, ge=50, le=5000)
    last_run_at: Optional[str] = None
    next_run_at: Optional[str] = None


class UserRole(str, Enum):
    ADMIN = "ADMIN"
    VIEWER = "VIEWER"


class UserPublic(BaseModel):
    user_id: str
    username: str
    display_name: str
    role: UserRole
    is_active: bool = True
    must_change_password: bool = False
    totp_enabled: bool = False
    created_at: str
    last_login_at: Optional[str] = None


class LoginRequest(BaseModel):
    username: str
    password: str


class Verify2FARequest(BaseModel):
    mfa_token: str
    code: str


class Enable2FARequest(BaseModel):
    code: str


class Disable2FARequest(BaseModel):
    password: str
    code: str


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    display_name: str = ""
    password: str = Field(min_length=8, max_length=128)
    role: UserRole = UserRole.VIEWER


class UpdateUserRequest(BaseModel):
    display_name: Optional[str] = None
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None
    new_password: Optional[str] = Field(default=None, min_length=8, max_length=128)
    reset_2fa: bool = False


class ScopePolicy(BaseModel):
    enforce: bool = False
    allowed_cidrs: List[str] = Field(default_factory=list)
    blocked_cidrs: List[str] = Field(default_factory=lambda: ["169.254.0.0/16"])


class SecurityPolicy(BaseModel):
    enforce_password_change: bool = True
    enforce_2fa_all: bool = False
    retention_days: int = Field(default=30, ge=7, le=365)


class AlertConfig(BaseModel):
    enabled: bool = False
    channel_type: str = "slack"  # slack, teams, webhook
    webhook_url: str = ""
    min_severity: str = "HIGH"  # CRITICAL, HIGH, MEDIUM
    only_new_drift: bool = True
    cooldown_minutes: int = Field(default=60, ge=5, le=1440)


class AuditLogEntry(BaseModel):
    log_id: str
    timestamp: str
    actor_username: str
    actor_role: str
    action: str
    target: str = ""
    ip_address: str = ""
    outcome: str = "SUCCESS"
    details: str = ""

