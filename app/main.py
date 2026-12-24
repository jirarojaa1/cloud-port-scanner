from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import ipaddress
import os
import re
import socket
import time
import urllib.parse
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel

from .alerter import (
    build_alert_payload,
    filter_alertable_findings,
    send_webhook_sync,
    validate_webhook_url,
)
from .auth import (
    build_otpauth_uri,
    generate_session_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    validate_password_strength,
    verify_password,
    verify_totp_code,
)
from .collectors.demo_seed import get_demo_cloud_inventory
from .models import (
    AlertConfig,
    AllowlistEntry,
    BulkTargetsRequest,
    ChangePasswordRequest,
    CloudAsset,
    CloudProvider,
    CreateTargetRequest,
    CreateUserRequest,
    Disable2FARequest,
    Enable2FARequest,
    FindingStatus,
    LoginRequest,
    PortFinding,
    RiskRule,
    ScanJobStatus,
    ScanRequest,
    ScanSummary,
    SchedulerConfig,
    ScopePolicy,
    SecurityPolicy,
    Severity,
    UpdateUserRequest,
    UserPublic,
    UserRole,
    Verify2FARequest,
)
from .port_profiles import build_port_profiles, resolve_scan_ports
from .qrcode_svg import generate_qr_svg
from .risk_engine import RiskEngine
from .scanner import ScopeGuardError, detect_scanner_capabilities, scan_targets_async
from .storage import Storage


BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"
ALLOWED_CIDRS_FILE = CONFIG_DIR / "allowed_cidrs.json"

SESSION_COOKIE_NAME = "cp_session"
SESSION_TTL_HOURS = 12
MFA_PENDING_TTL_MINUTES = 5
MAX_CIDR_EXPAND = 65536
USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,40}$")

risk_engine = RiskEngine(
    rules_path=CONFIG_DIR / "risk_rules.json",
    allowlist_path=CONFIG_DIR / "allowlist.json",
)
storage = Storage(db_path=DATA_DIR / "sentinel.db")
_scheduler_task: Optional[asyncio.Task] = None
_active_job_tasks: Dict[str, asyncio.Task] = {}
_active_job_cancel_events: Dict[str, asyncio.Event] = {}
_last_cleanup_ts: float = 0.0

_failed_attempts: Dict[str, List[float]] = defaultdict(list)
MAX_AUTH_FAILURES = 8
LOCKOUT_WINDOW_SEC = 300


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _client_ip(request: Optional[Request]) -> str:
    if not request:
        return "system"
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _audit(
    actor_username: str,
    actor_role: str,
    action: str,
    target: str = "",
    request: Optional[Request] = None,
    outcome: str = "SUCCESS",
    details: str = "",
) -> None:
    try:
        storage.append_audit_log(
            actor_username=actor_username,
            actor_role=actor_role,
            action=action,
            target=target,
            ip_address=_client_ip(request),
            outcome=outcome,
            details=details,
        )
    except Exception:
        pass


def _record_to_public(rec: dict) -> UserPublic:
    return UserPublic(
        user_id=rec["user_id"],
        username=rec["username"],
        display_name=rec["display_name"],
        role=UserRole(rec["role"]),
        is_active=bool(rec["is_active"]),
        must_change_password=bool(rec["must_change_password"]),
        totp_enabled=bool(rec["totp_enabled"]),
        created_at=rec["created_at"],
        last_login_at=rec["last_login_at"],
    )


def _check_rate_limit(key: str) -> None:
    now = time.time()
    recent = [t for t in _failed_attempts[key] if now - t < LOCKOUT_WINDOW_SEC]
    _failed_attempts[key] = recent
    if len(recent) >= MAX_AUTH_FAILURES:
        raise HTTPException(
            status_code=429,
            detail="พยายามเข้าสู่ระบบผิดพลาดหลายครั้ง กรุณารอ 5 นาทีแล้วลองใหม่",
        )


def _record_failure(key: str) -> None:
    _failed_attempts[key].append(time.time())


def _clear_failures(key: str) -> None:
    _failed_attempts.pop(key, None)


def _seed_default_admin_if_empty() -> None:
    if storage.count_users() > 0:
        return
    default_pw = os.environ.get("SENTINEL_ADMIN_PASSWORD", "Admin@2026!")
    storage.create_user(
        user_id="usr-admin-001",
        username="admin",
        display_name="SecOps Administrator",
        role=UserRole.ADMIN,
        password_hash=hash_password(default_pw),
        created_at=_utc_now_iso(),
        must_change_password=True,
    )


def _sync_allowlist_to_engine() -> None:
    db_entries = storage.list_allowlist()
    if not db_entries and risk_engine.allowlist:
        for entry in risk_engine.allowlist:
            storage.upsert_allowlist(entry)
        db_entries = storage.list_allowlist()
    risk_engine.allowlist = db_entries


def _seed_initial_targets_if_empty() -> None:
    if storage.count_targets() > 0:
        return
    assets = []
    for idx, (asset, _) in enumerate(get_demo_cloud_inventory()):
        asset.tier = "CRITICAL" if idx < 5 else "STANDARD"
        assets.append(asset)
    storage.upsert_targets_batch(assets)


def _run_demo_seed_if_empty() -> None:
    _seed_default_admin_if_empty()
    _sync_allowlist_to_engine()
    _seed_initial_targets_if_empty()
    if storage.get_latest_scan() is not None:
        return

    now = _utc_now_iso()
    scan_id = "SCAN-SEED-001"
    inventory = get_demo_cloud_inventory()
    findings: List[PortFinding] = []
    baseline_keys = {
        ("203.154.119.33", 3306),
        ("203.154.119.33", 22),
        ("203.154.82.14", 443),
        ("54.179.92.155", 5432),
        ("54.179.44.210", 443),
        ("20.205.61.140", 8080),
        ("20.205.61.140", 22),
    }

    for asset, results in inventory:
        for res in results:
            findings.append(
                risk_engine.evaluate(
                    scan_id=scan_id,
                    asset=asset,
                    scan_result=res,
                    previous_open_keys=baseline_keys,
                )
            )

    prev_stub = [f for f in findings if (f.public_ip, f.port) in baseline_keys]
    drift_events = risk_engine.compute_drift(scan_id, prev_stub, findings)
    summary = _build_summary(
        scan_id=scan_id,
        started_at=now,
        completed_at=now,
        mode="demo",
        providers=["INET Cloud", "AWS", "GCP", "Azure"],
        assets_scanned=len(inventory),
        findings=findings,
        new_drift_count=len([e for e in drift_events if e.event_type == "PORT_OPENED"]),
    )
    storage.save_scan(summary, findings, drift_events)

    cfg = storage.get_scheduler_config()
    if not cfg.next_run_at:
        cfg.next_run_at = (
            datetime.now(timezone.utc) + timedelta(minutes=cfg.interval_minutes)
        ).isoformat().replace("+00:00", "Z")
        storage.save_scheduler_config(cfg)


def _build_summary(
    scan_id: str,
    started_at: str,
    completed_at: str,
    mode: str,
    providers: List[str],
    assets_scanned: int,
    findings: List[PortFinding],
    new_drift_count: int,
) -> ScanSummary:
    open_list = [f for f in findings if f.status == FindingStatus.OPEN]
    return ScanSummary(
        scan_id=scan_id,
        started_at=started_at,
        completed_at=completed_at,
        mode=mode,
        providers=providers,
        assets_scanned=assets_scanned,
        open_findings=len(open_list),
        critical_count=sum(1 for f in open_list if f.severity == Severity.CRITICAL),
        high_count=sum(1 for f in open_list if f.severity == Severity.HIGH),
        medium_count=sum(1 for f in open_list if f.severity == Severity.MEDIUM),
        low_count=sum(1 for f in open_list if f.severity == Severity.LOW),
        new_drift_count=new_drift_count,
        exposure_score=risk_engine.calculate_exposure_score(findings),
    )


DOMAIN_NAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def _dns_lookup_ipv4(host: str) -> List[str]:
    """Resolve a domain name to deduplicated valid IPv4 unicast addresses."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(
            f"ไม่สามารถ DNS lookup โดเมน '{host}' เป็น IP ได้ — ปฏิเสธการลงทะเบียน"
        ) from exc

    resolved_ips: List[str] = []
    seen = set()
    for info in infos:
        ip_str = info[4][0]
        if ip_str in seen:
            continue
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_loopback or ip_obj.is_link_local:
            continue
        seen.add(ip_str)
        resolved_ips.append(str(ip_obj))

    if not resolved_ips:
        raise ValueError(
            f"โดเมน '{host}' ไม่พบ IPv4 สาธารณะ/ใช้งานได้จากการ DNS lookup — ปฏิเสธการลงทะเบียน"
        )
    return resolved_ips


def _resolve_target_input(raw_value: str) -> Tuple[List[str], Optional[str]]:
    """
    Parse a single IP, CIDR (up to /16), or Domain Name (or URL).
    If a domain name is provided, performs real DNS IPv4 lookup and refuses registration
    if it cannot be resolved to at least one valid unicast IPv4 address.
    Returns: (list_of_ips, resolved_domain_or_None)
    """
    val = raw_value.strip()
    if not val:
        raise ValueError("กรุณาระบุ Public IP, CIDR หรือ Domain Name")

    # Allow pasting a full URL like https://api.example.com/path -> extract hostname
    if "://" in val:
        parsed = urllib.parse.urlparse(val)
        val = (parsed.hostname or "").strip()
        if not val:
            raise ValueError(f"ไม่สามารถดึง Domain Name จาก URL: {raw_value}")

    if "/" in val:
        try:
            net = ipaddress.ip_network(val, strict=False)
        except ValueError as exc:
            raise ValueError(f"รูปแบบ CIDR ไม่ถูกต้อง: {val}") from exc
        if net.num_addresses > MAX_CIDR_EXPAND:
            raise ValueError(f"CIDR {val} เกินขนาดสูงสุด /16 ({MAX_CIDR_EXPAND} IPs) ต่อรายการ")
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        return [str(ip) for ip in hosts], None

    try:
        ip_obj = ipaddress.ip_address(val)
        if ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ValueError(f"ไม่รองรับ IP ประเภท multicast/unspecified: {val}")
        return [str(ip_obj)], None
    except ValueError as ip_err:
        if "ไม่รองรับ IP" in str(ip_err):
            raise

    # Treat as Domain Name (FQDN) -> validate syntax then require real DNS lookup
    host = val.rstrip(".").lower()
    if not DOMAIN_NAME_RE.match(host):
        raise ValueError(f"รูปแบบ IP, CIDR หรือ Domain Name ไม่ถูกต้อง: {val}")

    return _dns_lookup_ipv4(host), host


def _expand_ip_or_cidr(raw_value: str) -> List[str]:
    ips, _ = _resolve_target_input(raw_value)
    return ips


def _enforce_scope_policy(
    ips: Sequence[str],
    actor_username: str = "system",
    actor_role: str = "SYSTEM",
    request: Optional[Request] = None,
) -> None:
    """Enforce Hard Scope Allowlist and Blocked CIDRs before adding or scanning targets."""
    policy = storage.get_scope_policy(ALLOWED_CIDRS_FILE)
    blocked_nets = [ipaddress.ip_network(c, strict=False) for c in policy.blocked_cidrs if c.strip()]
    allowed_nets = [ipaddress.ip_network(c, strict=False) for c in policy.allowed_cidrs if c.strip()]

    for raw in ips:
        ip_obj = ipaddress.ip_address(raw)
        if any(ip_obj in net for net in blocked_nets):
            _audit(actor_username, actor_role, "SCOPE_BLOCKED", target=raw, request=request, outcome="BLOCKED", details="Matched blocked_cidrs")
            raise HTTPException(status_code=400, detail=f"Scope Guard บล็อก IP {raw} (อยู่ใน Blocked CIDRs)")
        if policy.enforce:
            if not allowed_nets:
                _audit(actor_username, actor_role, "SCOPE_BLOCKED", target=raw, request=request, outcome="BLOCKED", details="Hard scope enforced with empty allowed_cidrs")
                raise HTTPException(status_code=400, detail="เปิด Hard Scope Allowlist อยู่แต่ยังไม่ได้กำหนด Allowed CIDRs")
            if not any(ip_obj in net for net in allowed_nets):
                _audit(actor_username, actor_role, "SCOPE_BLOCKED", target=raw, request=request, outcome="BLOCKED", details="Outside allowed_cidrs")
                raise HTTPException(
                    status_code=400,
                    detail=f"Scope Guard บล็อก IP {raw}: อยู่นอกช่วง Allowed CIDRs ที่องค์กรอนุญาต",
                )


def _issue_session_cookie(request: Request, response: Response, user_id: str) -> str:
    raw_token = generate_session_token()
    now = datetime.now(timezone.utc)
    expires = (now + timedelta(hours=SESSION_TTL_HOURS)).isoformat().replace("+00:00", "Z")
    storage.create_session(
        token_hash=hash_token(raw_token),
        user_id=user_id,
        kind="session",
        expires_at=expires,
        created_at=now.isoformat().replace("+00:00", "Z"),
    )
    is_https = request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=SESSION_TTL_HOURS * 3600,
        path="/",
    )
    return raw_token


def _extract_session_token(request: Request) -> Optional[str]:
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.lower().startswith("bearer "):
        return auth_hdr[7:].strip() or None
    return None


def get_current_user(request: Request) -> UserPublic:
    """Authenticate session only (allows self-service password change & 2FA setup during onboarding gates)."""
    _seed_default_admin_if_empty()
    raw_token = _extract_session_token(request)
    if not raw_token:
        raise HTTPException(status_code=401, detail="Authentication required")
    sess = storage.get_session(hash_token(raw_token), kind="session")
    if not sess:
        raise HTTPException(status_code=401, detail="Invalid or expired session")
    try:
        exp = datetime.fromisoformat(sess["expires_at"].replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid session expiry")
    if datetime.now(timezone.utc) >= exp:
        storage.delete_session(sess["token_hash"])
        raise HTTPException(status_code=401, detail="Session expired")

    rec = storage.get_user_record_by_id(sess["user_id"])
    if not rec or not rec["is_active"]:
        raise HTTPException(status_code=401, detail="Account disabled or removed")
    return _record_to_public(rec)


def get_verified_user(user: UserPublic = Depends(get_current_user)) -> UserPublic:
    """Enforce Enterprise SecurityPolicy Hard Gates (mandatory default password change & 2FA enforcement)."""
    sec = storage.get_security_policy()
    if sec.enforce_password_change and user.must_change_password:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "PASSWORD_CHANGE_REQUIRED",
                "message": "กรุณาเปลี่ยนรหัสผ่านเริ่มต้นก่อนเข้าใช้งานระบบ",
            },
        )
    if sec.enforce_2fa_all and not user.totp_enabled:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "2FA_REQUIRED",
                "message": "นโยบายความปลอดภัยบังคับให้ทุกบัญชีเปิดใช้งาน 2FA ก่อนเข้าใช้งานระบบ",
            },
        )
    return user


def require_admin(user: UserPublic = Depends(get_verified_user)) -> UserPublic:
    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=403, detail="ต้องใช้สิทธิ์ Admin สำหรับดำเนินการนี้")
    return user


async def _dispatch_alerts_if_needed(scan_id: str, findings: List[PortFinding]) -> None:
    cfg = storage.get_alert_config()
    if not cfg.enabled or not cfg.webhook_url.strip():
        return
    recent_keys = storage.get_recent_alert_keys()
    alertable = filter_alertable_findings(cfg, findings, recent_keys)
    if not alertable:
        return
    title = f"CloudPort Sentinel: พบพอร์ตเสี่ยงใหม่ {len(alertable)} รายการ"
    payload = build_alert_payload(cfg.channel_type, title, alertable, scan_id)
    ok, msg = await asyncio.to_thread(send_webhook_sync, cfg.webhook_url, payload)
    if ok:
        storage.mark_alerts_sent([f"{f.public_ip}:{f.port}" for f in alertable])
        _audit("system", "SYSTEM", "ALERT_DISPATCHED", target=cfg.channel_type, outcome="SUCCESS", details=f"Sent {len(alertable)} alerts ({msg})")
    else:
        _audit("system", "SYSTEM", "ALERT_FAILED", target=cfg.channel_type, outcome="FAILED", details=msg)


async def _scheduler_loop() -> None:
    """Background polling loop for scheduled scans + daily DB auto-retention cleanup."""
    global _last_cleanup_ts
    while True:
        try:
            await asyncio.sleep(30)
            now_ts = time.time()
            # Daily DB retention cleanup (24h interval)
            if now_ts - _last_cleanup_ts >= 86400:
                sec = storage.get_security_policy()
                stats = storage.cleanup_old_data(sec.retention_days)
                _last_cleanup_ts = now_ts
                _audit("system", "SYSTEM", "DB_AUTO_CLEANUP", target="sentinel.db", details=f"db={stats['db_size_kb']}KB, scans_removed={stats['old_scans_removed']}")

            cfg = storage.get_scheduler_config()
            if not cfg.enabled:
                continue
            latest_job = storage.get_latest_scan_job()
            if latest_job and latest_job.status in ("QUEUED", "RUNNING") and latest_job.job_id in _active_job_tasks:
                continue

            now = datetime.now(timezone.utc)
            next_due = None
            if cfg.next_run_at:
                try:
                    next_due = datetime.fromisoformat(cfg.next_run_at.replace("Z", "+00:00"))
                except ValueError:
                    next_due = None
            if next_due is None or now >= next_due:
                req = ScanRequest(
                    providers=["INET Cloud", "AWS", "GCP", "Azure", "Custom"],
                    mode=cfg.mode,
                    target_tier=cfg.target_tier,
                    port_profile=cfg.port_profile,
                    custom_ports=cfg.custom_ports,
                    rate_pps=cfg.rate_pps,
                    rate_limit_concurrency=cfg.concurrency,
                    timeout_sec=cfg.timeout_sec,
                    chunk_size=cfg.chunk_size,
                )
                await execute_scan(req)
                cfg.last_run_at = _utc_now_iso()
                cfg.next_run_at = (
                    datetime.now(timezone.utc) + timedelta(minutes=cfg.interval_minutes)
                ).isoformat().replace("+00:00", "Z")
                storage.save_scheduler_config(cfg)
        except asyncio.CancelledError:
            break
        except Exception:
            await asyncio.sleep(60)


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI):
    global _scheduler_task, _last_cleanup_ts
    _run_demo_seed_if_empty()
    sec = storage.get_security_policy()
    storage.cleanup_old_data(sec.retention_days)
    _last_cleanup_ts = time.time()
    _scheduler_task = asyncio.create_task(_scheduler_loop())
    try:
        yield
    finally:
        if _scheduler_task:
            _scheduler_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await _scheduler_task
        for task in list(_active_job_tasks.values()):
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task


ENABLE_API_DOCS = os.environ.get("SENTINEL_ENABLE_DOCS", "0").strip().lower() in ("1", "true", "yes")

app = FastAPI(
    title="CloudPort Sentinel API",
    description="Enterprise High-Scale Public Cloud Port & Exposure Risk Scanner (v3.2 Hardened)",
    version="3.2.0",
    lifespan=lifespan,
    docs_url="/docs" if ENABLE_API_DOCS else None,
    redoc_url="/redoc" if ENABLE_API_DOCS else None,
    openapi_url="/openapi.json" if ENABLE_API_DOCS else None,
)


@app.middleware("http")
async def csrf_and_security_headers_middleware(request: Request, call_next):
    # CSRF protection for state-changing requests (blocks cross-site Origin / Sec-Fetch-Site)
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
        if sec_fetch_site and sec_fetch_site not in ("same-origin", "same-site", "none"):
            return JSONResponse(
                status_code=403,
                content={"detail": "CSRF protection blocked cross-site request"},
            )
        origin = request.headers.get("origin", "").strip()
        if origin:
            if origin.lower() == "null":
                return JSONResponse(
                    status_code=403,
                    content={"detail": "CSRF protection blocked null Origin"},
                )
            origin_netloc = (urllib.parse.urlparse(origin).netloc or "").lower()
            expected_host = (
                request.headers.get("x-forwarded-host")
                or request.headers.get("host")
                or ""
            ).split(",")[0].strip().lower()
            if expected_host and origin_netloc != expected_host:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "CSRF protection blocked mismatched Origin"},
                )

    response = await call_next(request)
    if request.url.path.startswith("/api/auth"):
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


class StatusUpdatePayload(BaseModel):
    status: FindingStatus


@app.get("/api/health")
def health_check() -> Dict:
    return {"status": "ok", "version": "3.2.0"}


@app.get("/api/system/capabilities")
def get_system_capabilities(_user: UserPublic = Depends(get_verified_user)) -> Dict:
    caps = detect_scanner_capabilities()
    latest_job = storage.get_latest_scan_job()
    db_size_kb = round(storage.db_path.stat().st_size / 1024, 1) if storage.db_path.exists() else 0.0
    return {
        **caps,
        "total_targets": storage.count_targets(),
        "db_size_kb": db_size_kb,
        "latest_job": latest_job.model_dump() if latest_job else None,
    }


@app.post("/api/system/cleanup")
def trigger_db_cleanup(request: Request, admin: UserPublic = Depends(require_admin)) -> Dict:
    sec = storage.get_security_policy()
    res = storage.cleanup_old_data(sec.retention_days)
    _audit(admin.username, admin.role.value, "DB_CLEANUP_RUN", target="sentinel.db", request=request, details=f"retention={sec.retention_days}d, size={res['db_size_kb']}KB")
    return res


@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return HTMLResponse("<h1>CloudPort Sentinel API is running. Place dashboard at static/index.html.</h1>")


# ---------------- Authentication & 2FA Endpoints ----------------


@app.post("/api/auth/login")
def login(payload: LoginRequest, request: Request, response: Response) -> Dict:
    _seed_default_admin_if_empty()
    uname = payload.username.strip().lower()
    cip = _client_ip(request)
    rate_key = f"{cip}:{uname}"
    _check_rate_limit(rate_key)

    rec = storage.get_user_record_by_username(uname)
    if not rec or not verify_password(payload.password, rec["password_hash"]):
        _record_failure(rate_key)
        _audit(uname or "unknown", "UNKNOWN", "LOGIN_FAILED", target=uname, request=request, outcome="FAILED", details="Invalid credentials")
        raise HTTPException(status_code=401, detail="ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง")
    if not rec["is_active"]:
        _audit(uname, rec["role"], "LOGIN_FAILED", target=uname, request=request, outcome="BLOCKED", details="Account disabled")
        raise HTTPException(status_code=403, detail="บัญชีนี้ถูกระงับการใช้งาน กรุณาติดต่อ Admin")

    _clear_failures(rate_key)

    if rec["totp_enabled"] and rec["totp_secret"]:
        mfa_token = generate_session_token()
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(minutes=MFA_PENDING_TTL_MINUTES)).isoformat().replace("+00:00", "Z")
        storage.create_session(
            token_hash=hash_token(mfa_token),
            user_id=rec["user_id"],
            kind="mfa_pending",
            expires_at=expires,
            created_at=now.isoformat().replace("+00:00", "Z"),
        )
        return {"status": "2fa_required", "mfa_token": mfa_token, "username": rec["username"]}

    storage.update_user_fields(rec["user_id"], last_login_at=_utc_now_iso())
    raw_token = _issue_session_cookie(request, response, rec["user_id"])
    updated = storage.get_user_record_by_id(rec["user_id"])
    pub = _record_to_public(updated)
    sec = storage.get_security_policy()
    _audit(pub.username, pub.role.value, "LOGIN_SUCCESS", target=pub.username, request=request)
    return {
        "status": "ok",
        "token": raw_token,
        "user": pub.model_dump(),
        "security_policy": sec.model_dump(),
    }


@app.post("/api/auth/verify-2fa")
def verify_2fa(payload: Verify2FARequest, request: Request, response: Response) -> Dict:
    cip = _client_ip(request)
    rate_key = f"2fa:{cip}"
    _check_rate_limit(rate_key)

    sess = storage.get_session(hash_token(payload.mfa_token), kind="mfa_pending")
    if not sess:
        _record_failure(rate_key)
        raise HTTPException(status_code=401, detail="รหัสยืนยันหมดอายุ กรุณาเข้าสู่ระบบใหม่อีกครั้ง")

    exp = datetime.fromisoformat(sess["expires_at"].replace("Z", "+00:00"))
    if datetime.now(timezone.utc) >= exp:
        storage.delete_session(sess["token_hash"])
        raise HTTPException(status_code=401, detail="รหัสยืนยันหมดอายุ กรุณาเข้าสู่ระบบใหม่อีกครั้ง")

    rec = storage.get_user_record_by_id(sess["user_id"])
    if not rec or not rec["is_active"] or not rec["totp_secret"]:
        raise HTTPException(status_code=401, detail="บัญชีไม่พร้อมใช้งาน 2FA")

    ok, matched_step = verify_totp_code(
        rec["totp_secret"],
        payload.code,
        window=1,
        last_used_step=rec["last_totp_step"],
    )
    if not ok:
        _record_failure(rate_key)
        _audit(rec["username"], rec["role"], "LOGIN_2FA_FAILED", target=rec["username"], request=request, outcome="FAILED")
        raise HTTPException(status_code=401, detail="รหัส 2FA (6 หลัก) ไม่ถูกต้องหรือถูกใช้ไปแล้ว")

    _clear_failures(rate_key)
    storage.delete_session(sess["token_hash"])
    storage.update_user_fields(rec["user_id"], last_totp_step=matched_step, last_login_at=_utc_now_iso())
    raw_token = _issue_session_cookie(request, response, rec["user_id"])
    updated = storage.get_user_record_by_id(rec["user_id"])
    pub = _record_to_public(updated)
    sec = storage.get_security_policy()
    _audit(pub.username, pub.role.value, "LOGIN_2FA_SUCCESS", target=pub.username, request=request)
    return {
        "status": "ok",
        "token": raw_token,
        "user": pub.model_dump(),
        "security_policy": sec.model_dump(),
    }


@app.post("/api/auth/logout")
def logout(request: Request, response: Response) -> Dict:
    raw_token = _extract_session_token(request)
    if raw_token:
        sess = storage.get_session(hash_token(raw_token), kind="session")
        if sess:
            rec = storage.get_user_record_by_id(sess["user_id"])
            if rec:
                _audit(rec["username"], rec["role"], "LOGOUT", target=rec["username"], request=request)
        storage.delete_session(hash_token(raw_token))
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def get_me(user: UserPublic = Depends(get_current_user)) -> Dict:
    sec = storage.get_security_policy()
    return {
        **user.model_dump(),
        "password_change_required": bool(sec.enforce_password_change and user.must_change_password),
        "twofa_setup_required": bool(sec.enforce_2fa_all and not user.totp_enabled),
    }


@app.post("/api/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    user: UserPublic = Depends(get_current_user),
) -> Dict:
    rec = storage.get_user_record_by_id(user.user_id)
    if not rec or not verify_password(payload.current_password, rec["password_hash"]):
        raise HTTPException(status_code=400, detail="รหัสผ่านเดิมไม่ถูกต้อง")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=400, detail="รหัสผ่านใหม่ต้องไม่ซ้ำกับรหัสผ่านเดิม")
    try:
        validate_password_strength(payload.new_password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    updated = storage.update_user_fields(
        user.user_id,
        password_hash=hash_password(payload.new_password),
        must_change_password=0,
    )
    # Revoke all prior sessions on other devices and rotate the active session token
    storage.delete_user_sessions(user.user_id)
    new_token = _issue_session_cookie(request, response, user.user_id)
    _audit(user.username, user.role.value, "PASSWORD_CHANGED", target=user.username, request=request, details="All prior sessions revoked & rotated")
    return {"status": "ok", "token": new_token, "user": updated.model_dump()}


@app.post("/api/auth/2fa/setup")
def setup_2fa(user: UserPublic = Depends(get_current_user)) -> Dict:
    secret = generate_totp_secret()
    storage.update_user_fields(user.user_id, totp_pending_secret=secret)
    uri = build_otpauth_uri(user.username, secret)
    qr_svg = generate_qr_svg(uri, pixel_size=210)
    return {"secret": secret, "otpauth_uri": uri, "qr_svg": qr_svg}


@app.post("/api/auth/2fa/enable")
def enable_2fa(
    payload: Enable2FARequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
) -> Dict:
    rec = storage.get_user_record_by_id(user.user_id)
    pending = rec["totp_pending_secret"] if rec else None
    if not pending:
        raise HTTPException(status_code=400, detail="ยังไม่ได้เริ่มตั้งค่า 2FA กรุณากดสร้าง QR Code ก่อน")
    ok, matched_step = verify_totp_code(pending, payload.code, window=1)
    if not ok:
        raise HTTPException(status_code=400, detail="รหัส 6 หลักไม่ถูกต้อง กรุณาตรวจสอบเวลาบนมือถือและลองใหม่")
    updated = storage.update_user_fields(
        user.user_id,
        totp_secret=pending,
        totp_pending_secret=None,
        totp_enabled=1,
        last_totp_step=matched_step,
    )
    _audit(user.username, user.role.value, "2FA_ENABLED", target=user.username, request=request)
    return {"status": "2fa_enabled", "user": updated.model_dump()}


@app.post("/api/auth/2fa/disable")
def disable_2fa(
    payload: Disable2FARequest,
    request: Request,
    user: UserPublic = Depends(get_current_user),
) -> Dict:
    sec = storage.get_security_policy()
    if sec.enforce_2fa_all:
        raise HTTPException(status_code=403, detail="ไม่สามารถปิด 2FA ได้เนื่องจากองค์กรเปิดนโยบายบังคับใช้ 2FA ทุกคน")
    rec = storage.get_user_record_by_id(user.user_id)
    if not rec or not verify_password(payload.password, rec["password_hash"]):
        raise HTTPException(status_code=400, detail="รหัสผ่านไม่ถูกต้อง")
    if rec["totp_enabled"] and rec["totp_secret"]:
        ok, _ = verify_totp_code(rec["totp_secret"], payload.code, window=1)
        if not ok:
            raise HTTPException(status_code=400, detail="รหัส 2FA ไม่ถูกต้อง")
    updated = storage.update_user_fields(
        user.user_id,
        totp_secret=None,
        totp_pending_secret=None,
        totp_enabled=0,
        last_totp_step=None,
    )
    _audit(user.username, user.role.value, "2FA_DISABLED", target=user.username, request=request)
    return {"status": "2fa_disabled", "user": updated.model_dump()}


# ---------------- Enterprise Security Policy, Scope Guard, Alerts & Audit Logs ----------------


@app.get("/api/security/policy")
def get_security_policy(_user: UserPublic = Depends(get_verified_user)) -> Dict:
    return storage.get_security_policy().model_dump()


@app.put("/api/security/policy")
def update_security_policy(
    payload: SecurityPolicy,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    if payload.enforce_2fa_all and not admin.totp_enabled:
        raise HTTPException(
            status_code=400,
            detail="กรุณาเปิดใช้งาน 2FA บนบัญชี Admin ของคุณก่อน เพื่อป้องกันการล็อกตัวเองออกจากระบบ",
        )
    storage.save_security_policy(payload)
    _audit(
        admin.username,
        admin.role.value,
        "SECURITY_POLICY_UPDATED",
        target="security_policy",
        request=request,
        details=f"enforce_pw={payload.enforce_password_change}, enforce_2fa={payload.enforce_2fa_all}, retention={payload.retention_days}d",
    )
    return payload.model_dump()


@app.get("/api/security/scope")
def get_scope_policy(_user: UserPublic = Depends(get_verified_user)) -> Dict:
    return storage.get_scope_policy(ALLOWED_CIDRS_FILE).model_dump()


@app.put("/api/security/scope")
def update_scope_policy(
    payload: ScopePolicy,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    cleaned_allowed = []
    for raw in payload.allowed_cidrs:
        s = raw.strip()
        if not s:
            continue
        try:
            cleaned_allowed.append(str(ipaddress.ip_network(s, strict=False)))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"รูปแบบ Allowed CIDR ไม่ถูกต้อง: {s}") from exc

    cleaned_blocked = []
    for raw in payload.blocked_cidrs:
        s = raw.strip()
        if not s:
            continue
        try:
            cleaned_blocked.append(str(ipaddress.ip_network(s, strict=False)))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=f"รูปแบบ Blocked CIDR ไม่ถูกต้อง: {s}") from exc

    if payload.enforce and not cleaned_allowed:
        raise HTTPException(status_code=400, detail="ต้องระบุอย่างน้อย 1 Allowed CIDR ก่อนเปิดใช้งาน Hard Scope")

    final_policy = ScopePolicy(enforce=payload.enforce, allowed_cidrs=cleaned_allowed, blocked_cidrs=cleaned_blocked)
    storage.save_scope_policy(final_policy)
    _audit(
        admin.username,
        admin.role.value,
        "SCOPE_POLICY_UPDATED",
        target="scope_policy",
        request=request,
        details=f"enforce={final_policy.enforce}, allowed={len(cleaned_allowed)}, blocked={len(cleaned_blocked)}",
    )
    return final_policy.model_dump()


@app.get("/api/alerts/config")
def get_alert_config(_admin: UserPublic = Depends(require_admin)) -> Dict:
    return storage.get_alert_config().model_dump()


@app.put("/api/alerts/config")
def update_alert_config(
    payload: AlertConfig,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    if payload.webhook_url.strip():
        try:
            payload.webhook_url = validate_webhook_url(payload.webhook_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if payload.enabled and not payload.webhook_url:
        raise HTTPException(status_code=400, detail="กรุณาระบุ Webhook URL ก่อนเปิดใช้งานการแจ้งเตือน")
    storage.save_alert_config(payload)
    _audit(
        admin.username,
        admin.role.value,
        "ALERT_CONFIG_UPDATED",
        target=payload.channel_type,
        request=request,
        details=f"enabled={payload.enabled}, min_sev={payload.min_severity}, cooldown={payload.cooldown_minutes}m",
    )
    return payload.model_dump()


@app.post("/api/alerts/test")
async def test_alert_webhook(request: Request, admin: UserPublic = Depends(require_admin)) -> Dict:
    cfg = storage.get_alert_config()
    if not cfg.webhook_url.strip():
        raise HTTPException(status_code=400, detail="ยังไม่ได้ตั้งค่า Webhook URL")
    sample = PortFinding(
        finding_id="FND-TEST-001",
        scan_id="SCAN-TEST",
        cloud_provider="INET Cloud",
        account_or_vdc="vdc-prod-test",
        region="TH-BKK-IDC3",
        resource_name="sentinel-alert-test",
        resource_type="Test Notification",
        public_ip="203.154.82.41",
        port=6379,
        service="Redis (Test Alert)",
        severity=Severity.CRITICAL,
        category="Test",
        status=FindingStatus.OPEN,
        is_new_drift=True,
        owner=admin.username,
        team="SecOps",
        firewall_ref="edge-gw-test",
        description="Test alert from CloudPort Sentinel",
        remediation="No action needed — this is a connectivity test.",
    )
    payload = build_alert_payload(cfg.channel_type, "CloudPort Sentinel — Test Alert Notification", [sample], "SCAN-TEST")
    ok, msg = await asyncio.to_thread(send_webhook_sync, cfg.webhook_url, payload)
    _audit(admin.username, admin.role.value, "ALERT_TEST_SENT", target=cfg.channel_type, request=request, outcome="SUCCESS" if ok else "FAILED", details=msg)
    if not ok:
        raise HTTPException(status_code=502, detail=f"ส่ง Webhook ไม่สำเร็จ: {msg}")
    return {"status": "sent", "detail": msg}


@app.get("/api/audit/logs")
def get_audit_logs(
    page: int = 1,
    page_size: int = 50,
    search: str = "",
    action: str = "All",
    _admin: UserPublic = Depends(require_admin),
) -> Dict:
    return storage.query_audit_logs_paginated(page=page, page_size=page_size, search=search, action=action)


@app.get("/api/audit/export.csv")
def export_audit_logs_csv(_admin: UserPublic = Depends(require_admin)):
    logs = storage.list_audit_logs_for_export(limit=10000)
    cols = ["log_id", "timestamp", "actor_username", "actor_role", "action", "target", "ip_address", "outcome", "details"]

    def generate():
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(cols)
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)
        for item in logs:
            d = item.model_dump()
            writer.writerow([d.get(c, "") for c in cols])
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

    return StreamingResponse(
        generate(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="cloudport-sentinel-audit-log.csv"'},
    )


# ---------------- User Management Endpoints (Admin Only) ----------------


@app.get("/api/users")
def list_users(_admin: UserPublic = Depends(require_admin)) -> List[Dict]:
    return [u.model_dump() for u in storage.list_users()]


@app.post("/api/users")
def create_user(
    payload: CreateUserRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    uname = payload.username.strip().lower()
    if not USERNAME_RE.match(uname):
        raise HTTPException(status_code=400, detail="Username ต้องเป็น a-z, 0-9, ., _, - ยาว 3-40 ตัวอักษร")
    if storage.get_user_record_by_username(uname):
        raise HTTPException(status_code=409, detail=f"Username '{uname}' มีอยู่ในระบบแล้ว")
    try:
        validate_password_strength(payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    user = storage.create_user(
        user_id=f"usr-{uuid.uuid4().hex[:8]}",
        username=uname,
        display_name=payload.display_name.strip() or uname,
        role=payload.role,
        password_hash=hash_password(payload.password),
        created_at=_utc_now_iso(),
        must_change_password=True,
    )
    _audit(admin.username, admin.role.value, "USER_CREATED", target=user.username, request=request, details=f"role={user.role.value}")
    return user.model_dump()


@app.patch("/api/users/{user_id}")
def update_user(
    user_id: str,
    payload: UpdateUserRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    rec = storage.get_user_record_by_id(user_id)
    if not rec:
        raise HTTPException(status_code=404, detail="ไม่พบผู้ใช้งาน")

    demoting_admin = rec["role"] == "ADMIN" and (
        (payload.role is not None and payload.role != UserRole.ADMIN)
        or (payload.is_active is False)
    )
    if demoting_admin and storage.count_active_admins() <= 1:
        raise HTTPException(status_code=400, detail="ไม่สามารถลดสิทธิ์หรือปิด Admin คนสุดท้ายของระบบได้")
    if user_id == admin.user_id and payload.is_active is False:
        raise HTTPException(status_code=400, detail="ไม่สามารถปิดบัญชีที่กำลังใช้งานอยู่ได้")

    updates = {}
    notes = []
    if payload.display_name is not None:
        updates["display_name"] = payload.display_name.strip() or rec["username"]
    if payload.role is not None:
        updates["role"] = payload.role.value
        notes.append(f"role={payload.role.value}")
    if payload.is_active is not None:
        updates["is_active"] = 1 if payload.is_active else 0
        notes.append(f"active={payload.is_active}")
        if not payload.is_active:
            storage.delete_user_sessions(user_id)
    if payload.new_password:
        try:
            validate_password_strength(payload.new_password)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        updates["password_hash"] = hash_password(payload.new_password)
        updates["must_change_password"] = 1
        storage.delete_user_sessions(user_id)
        notes.append("password_reset")
    if payload.reset_2fa:
        updates["totp_secret"] = None
        updates["totp_pending_secret"] = None
        updates["totp_enabled"] = 0
        updates["last_totp_step"] = None
        notes.append("2fa_reset")

    updated = storage.update_user_fields(user_id, **updates)
    _audit(admin.username, admin.role.value, "USER_UPDATED", target=rec["username"], request=request, details=", ".join(notes))
    return updated.model_dump()


@app.delete("/api/users/{user_id}")
def delete_user(
    user_id: str,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    if user_id == admin.user_id:
        raise HTTPException(status_code=400, detail="ไม่สามารถลบบัญชีของตัวเองได้")
    rec = storage.get_user_record_by_id(user_id)
    if not rec:
        raise HTTPException(status_code=404, detail="ไม่พบผู้ใช้งาน")
    if rec["role"] == "ADMIN" and rec["is_active"] and storage.count_active_admins() <= 1:
        raise HTTPException(status_code=400, detail="ไม่สามารถลบ Admin คนสุดท้ายของระบบได้")
    storage.delete_user(user_id)
    _audit(admin.username, admin.role.value, "USER_DELETED", target=rec["username"], request=request)
    return {"deleted": user_id}


# ---------------- High-Scale Dashboard & Paginated Endpoints ----------------


@app.get("/api/overview")
def get_overview(user: UserPublic = Depends(get_verified_user)) -> Dict:
    _run_demo_seed_if_empty()
    latest = storage.get_latest_scan()
    stats = storage.get_dashboard_stats(latest.scan_id if latest else None)
    findings_page = storage.query_findings_paginated(page=1, page_size=50, status="OPEN")
    targets_page = storage.query_targets_paginated(page=1, page_size=50)
    drift = storage.get_drift_events(limit=30)
    allowlist = storage.list_allowlist()
    scheduler = storage.get_scheduler_config()
    latest_job = storage.get_latest_scan_job()
    caps = detect_scanner_capabilities()
    caps["db_size_kb"] = round(storage.db_path.stat().st_size / 1024, 1) if storage.db_path.exists() else 0.0
    scope_policy = storage.get_scope_policy(ALLOWED_CIDRS_FILE)
    security_policy = storage.get_security_policy()

    summary_dict = latest.model_dump() if latest else None
    if summary_dict:
        summary_dict["assets_scanned"] = stats["total_targets"]
        summary_dict["open_findings"] = stats["open_total"]
        summary_dict["critical_count"] = stats["critical"]
        summary_dict["high_count"] = stats["high"]
        summary_dict["medium_count"] = stats["medium"]
        summary_dict["low_count"] = stats["low"]
        summary_dict["new_drift_count"] = stats["new_drift"]
        summary_dict["exposure_score"] = stats["exposure_score"]

    payload: Dict = {
        "user": user.model_dump(),
        "summary": summary_dict,
        "stats": stats,
        "findings": findings_page["items"],
        "findings_page": findings_page,
        "targets": targets_page["items"],
        "targets_page": targets_page,
        "drift_events": [e.model_dump() for e in drift],
        "allowlist": [a.model_dump() for a in allowlist],
        "rules": [r.model_dump() for r in sorted(risk_engine.rules_by_port.values(), key=lambda x: x.port)],
        "port_profiles": [
            {k: v for k, v in prof.items() if k != "ports"}
            for prof in build_port_profiles(risk_engine.get_default_scan_ports()).values()
        ],
        "scheduler": scheduler.model_dump(),
        "capabilities": caps,
        "latest_job": latest_job.model_dump() if latest_job else None,
        "recent_jobs": [j.model_dump() for j in storage.list_recent_scan_jobs(limit=10)],
        "scope_policy": scope_policy.model_dump(),
        "security_policy": security_policy.model_dump(),
    }
    if user.role == UserRole.ADMIN:
        payload["users"] = [u.model_dump() for u in storage.list_users()]
        payload["alert_config"] = storage.get_alert_config().model_dump()
        payload["audit_page"] = storage.query_audit_logs_paginated(page=1, page_size=30)
    return payload


@app.get("/api/port-profiles")
def get_port_profiles(_user: UserPublic = Depends(get_verified_user)) -> List[Dict]:
    return [
        {k: v for k, v in prof.items() if k != "ports"}
        for prof in build_port_profiles(risk_engine.get_default_scan_ports()).values()
    ]


@app.get("/api/targets/page")
def list_targets_paginated(
    page: int = 1,
    page_size: int = 50,
    search: str = "",
    provider: str = "All",
    tier: str = "ALL",
    _user: UserPublic = Depends(get_verified_user),
) -> Dict:
    _seed_initial_targets_if_empty()
    return storage.query_targets_paginated(page=page, page_size=page_size, search=search, provider=provider, tier=tier)


@app.get("/api/targets")
def list_targets(limit: int = 500, _user: UserPublic = Depends(get_verified_user)) -> List[Dict]:
    _seed_initial_targets_if_empty()
    return storage.query_targets_paginated(page=1, page_size=min(limit, 500))["items"]


@app.post("/api/targets")
def create_target(
    req: CreateTargetRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    try:
        ips, resolved_domain = _resolve_target_input(req.public_ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    _enforce_scope_policy(ips, actor_username=admin.username, actor_role=admin.role.value, request=request)

    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    tier = "CRITICAL" if req.tier.upper() == "CRITICAL" else "STANDARD"
    batch: List[CloudAsset] = []
    for ip in ips:
        batch.append(
            CloudAsset(
                asset_id=f"tgt-{ip.replace('.', '-').replace(':', '-')}",
                cloud_provider=req.cloud_provider,
                account_or_vdc=req.account_or_vdc.strip() or "vdc-default",
                region=req.region.strip() or "TH-BKK-IDC3",
                resource_name=req.resource_name.strip() or resolved_domain or f"host-{ip}",
                resource_type=req.resource_type.strip() or ("Domain Endpoint" if resolved_domain else "Public Endpoint"),
                public_ip=ip,
                owner=req.owner.strip() or "unassigned@company.co.th",
                team=req.team.strip() or "Infra Ops",
                firewall_ref=req.firewall_ref.strip() or "edge-gw-default",
                changed_by=admin.username,
                changed_at=now_str,
                tier=tier,
            )
        )

    added = storage.upsert_targets_batch(batch)
    audit_details = f"count={added}, provider={req.cloud_provider.value}, tier={tier}"
    if resolved_domain:
        audit_details += f", domain={resolved_domain}, resolved_ips={','.join(ips[:5])}"
    _audit(admin.username, admin.role.value, "TARGET_ADDED", target=req.public_ip, request=request, details=audit_details)
    return {
        "added_count": added,
        "total_targets": storage.count_targets(),
        "resolved_domain": resolved_domain,
        "resolved_ips": ips[:25],
        "targets": [a.model_dump() for a in batch[:25]],
    }


@app.post("/api/targets/bulk")
def create_targets_bulk(
    req: BulkTargetsRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    batch: List[CloudAsset] = []
    errors: List[str] = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    provider_lookup = {p.value.lower(): p for p in CloudProvider}
    default_tier = "CRITICAL" if req.default_tier.upper() == "CRITICAL" else "STANDARD"
    total_added = 0

    for line_no, raw_line in enumerate(req.lines.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        ip_or_cidr = parts[0]
        resource_name = parts[1] if len(parts) > 1 and parts[1] else ""
        owner = parts[2] if len(parts) > 2 and parts[2] else req.default_owner
        prov_str = parts[3].lower() if len(parts) > 3 and parts[3] else req.default_provider.value.lower()
        provider = provider_lookup.get(prov_str, req.default_provider)
        tier = parts[4].upper() if len(parts) > 4 and parts[4].upper() in ("CRITICAL", "STANDARD") else default_tier

        try:
            ips, resolved_domain = _resolve_target_input(ip_or_cidr)
            _enforce_scope_policy(ips, actor_username=admin.username, actor_role=admin.role.value, request=request)
        except (ValueError, HTTPException) as exc:
            detail = exc.detail if isinstance(exc, HTTPException) else str(exc)
            errors.append(f"Line {line_no}: {detail}")
            continue

        for ip in ips:
            batch.append(
                CloudAsset(
                    asset_id=f"tgt-{ip.replace('.', '-').replace(':', '-')}",
                    cloud_provider=provider,
                    account_or_vdc="manual-import",
                    region=req.default_region,
                    resource_name=resource_name or resolved_domain or f"host-{ip}",
                    resource_type="Domain Endpoint" if resolved_domain else "Public Endpoint",
                    public_ip=ip,
                    owner=owner,
                    team=req.default_team,
                    firewall_ref="edge-gw-default",
                    changed_by=admin.username,
                    changed_at=now_str,
                    tier=tier,
                )
            )
            if len(batch) >= 10000:
                total_added += storage.upsert_targets_batch(batch)
                batch.clear()

    total_added += storage.upsert_targets_batch(batch)
    _audit(admin.username, admin.role.value, "TARGET_BULK_IMPORTED", target=f"{total_added} IPs", request=request, details=f"errors={len(errors)}")
    return {
        "added_count": total_added,
        "total_targets": storage.count_targets(),
        "targets": [a.model_dump() for a in batch[:25]],
        "errors": errors[:50],
    }


@app.delete("/api/targets/{asset_id}")
def delete_target(
    asset_id: str,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    deleted = storage.delete_target(asset_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Target not found")
    _audit(admin.username, admin.role.value, "TARGET_DELETED", target=asset_id, request=request)
    return {"deleted": asset_id, "total_targets": storage.count_targets()}


@app.get("/api/scheduler")
def get_scheduler(_user: UserPublic = Depends(get_verified_user)) -> Dict:
    return storage.get_scheduler_config().model_dump()


@app.put("/api/scheduler")
def update_scheduler(
    cfg: SchedulerConfig,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    try:
        resolved_ports, norm_prof = resolve_scan_ports(
            port_profile=cfg.port_profile,
            custom_ports=cfg.custom_ports,
            explicit_ports=None,
            risk_rule_ports=risk_engine.get_default_scan_ports(),
            target_count=1,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    cfg.port_profile = norm_prof
    next_run = (
        (datetime.now(timezone.utc) + timedelta(minutes=cfg.interval_minutes))
        .isoformat()
        .replace("+00:00", "Z")
        if cfg.enabled
        else None
    )
    existing = storage.get_scheduler_config()
    cfg.last_run_at = existing.last_run_at
    cfg.next_run_at = next_run
    storage.save_scheduler_config(cfg)
    _audit(
        admin.username,
        admin.role.value,
        "SCHEDULER_UPDATED",
        target=f"{cfg.interval_minutes}m",
        request=request,
        details=f"enabled={cfg.enabled}, tier={cfg.target_tier}, profile={norm_prof}({len(resolved_ports)}p), rate={cfg.rate_pps}pps",
    )
    return cfg.model_dump()


@app.get("/api/findings/page")
def list_findings_paginated(
    page: int = 1,
    page_size: int = 50,
    search: str = "",
    provider: str = "All",
    severity: str = "All",
    status: str = "OPEN",
    drift_only: bool = False,
    _user: UserPublic = Depends(get_verified_user),
) -> Dict:
    _run_demo_seed_if_empty()
    return storage.query_findings_paginated(
        page=page,
        page_size=page_size,
        search=search,
        provider=provider,
        severity=severity,
        status=status,
        drift_only=drift_only,
    )


@app.get("/api/findings/export.csv")
def export_findings_csv(
    status: str = "All",
    provider: str = "All",
    severity: str = "All",
    _user: UserPublic = Depends(get_verified_user),
):
    findings = storage.get_findings()
    cols = [
        "finding_id", "severity", "status", "cloud_provider", "region", "account_or_vdc",
        "resource_name", "public_ip", "port", "service", "owner", "team", "firewall_ref", "changed_by",
    ]

    def generate():
        buf = io.StringIO()
        buf.write("\ufeff")
        writer = csv.writer(buf)
        writer.writerow(cols)
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)

        for f in findings:
            if status != "All" and f.status.value.lower() != status.lower():
                continue
            if provider != "All" and f.cloud_provider.lower() != provider.lower():
                continue
            if severity != "All" and f.severity.value.lower() != severity.lower():
                continue
            d = f.model_dump()
            writer.writerow([d.get(c, "") for c in cols])
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

    return StreamingResponse(
        generate(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="cloudport-sentinel-report.csv"'},
    )


@app.get("/api/findings")
def list_findings(
    provider: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 500,
    _user: UserPublic = Depends(get_verified_user),
) -> List[Dict]:
    _run_demo_seed_if_empty()
    res = storage.query_findings_paginated(
        page=1,
        page_size=min(limit, 500),
        provider=provider or "All",
        severity=severity or "All",
        status=status or "All",
    )
    return res["items"]


@app.patch("/api/findings/{finding_id}/status")
def patch_finding_status(
    finding_id: str,
    payload: StatusUpdatePayload,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    updated = storage.update_finding_status(finding_id, payload.status)
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    _audit(admin.username, admin.role.value, "FINDING_STATUS_CHANGED", target=f"{updated.public_ip}:{updated.port}", request=request, details=f"status={payload.status.value}")
    return updated.model_dump()


@app.get("/api/allowlist")
def get_allowlist(_user: UserPublic = Depends(get_verified_user)) -> List[Dict]:
    _sync_allowlist_to_engine()
    return [a.model_dump() for a in storage.list_allowlist()]


@app.post("/api/allowlist")
def add_allowlist(
    entry: AllowlistEntry,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    storage.upsert_allowlist(entry)
    _sync_allowlist_to_engine()
    for f in storage.get_findings():
        if f.public_ip == entry.ip and f.port == entry.port:
            storage.update_finding_status(f.finding_id, FindingStatus.ALLOWLISTED)
    _audit(admin.username, admin.role.value, "ALLOWLIST_ADDED", target=f"{entry.ip}:{entry.port}", request=request, details=entry.reason)
    return entry.model_dump()


@app.delete("/api/allowlist/{entry_id}")
def remove_allowlist(
    entry_id: str,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    deleted = storage.delete_allowlist(entry_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    _sync_allowlist_to_engine()
    _audit(admin.username, admin.role.value, "ALLOWLIST_REMOVED", target=entry_id, request=request)
    return {"deleted": entry_id}


@app.get("/api/rules")
def get_rules(_user: UserPublic = Depends(get_verified_user)) -> List[Dict]:
    return [r.model_dump() for r in sorted(risk_engine.rules_by_port.values(), key=lambda x: x.port)]


@app.post("/api/rules")
def upsert_rule(
    rule: RiskRule,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    risk_engine.rules_by_port[rule.port] = rule
    _audit(admin.username, admin.role.value, "RULE_UPDATED", target=f"{rule.port}/tcp", request=request, details=f"{rule.service} ({rule.severity.value})")
    return rule.model_dump()


# ---------------- High-Scale Scan Execution & Background Jobs ----------------


async def execute_scan(
    req: ScanRequest,
    job: Optional[ScanJobStatus] = None,
    cancel_event: Optional[asyncio.Event] = None,
    actor_username: str = "system",
    actor_role: str = "SYSTEM",
) -> Dict:
    _sync_allowlist_to_engine()
    _seed_initial_targets_if_empty()
    previous_findings = storage.get_findings()
    prev_open_keys = {(f.public_ip, f.port) for f in previous_findings if f.status == FindingStatus.OPEN}

    scan_id = f"SCAN-{uuid.uuid4().hex[:8].upper()}"
    started_at = _utc_now_iso()
    findings: List[PortFinding] = []
    assets_scanned = 0

    if req.mode == "live_tcp":
        registered = storage.list_targets(
            providers=None if req.custom_targets else req.providers,
            tier="ALL" if req.custom_targets else req.target_tier,
        )
        reg_by_ip = {t.public_ip: t for t in registered}

        target_ips = req.custom_targets if req.custom_targets else [t.public_ip for t in registered]
        if not target_ips:
            raise HTTPException(status_code=400, detail="ไม่พบ Public IP เป้าหมายสำหรับสแกน")

        try:
            ports, norm_profile = resolve_scan_ports(
                port_profile=req.port_profile,
                custom_ports=req.custom_ports,
                explicit_ports=req.ports,
                risk_rule_ports=risk_engine.get_default_scan_ports(),
                target_count=len(set(target_ips)),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        _enforce_scope_policy(target_ips, actor_username=actor_username, actor_role=actor_role)

        if job:
            job.status = "RUNNING"
            job.stage = "DISCOVERY"
            job.port_profile = norm_profile
            job.ports_count = len(ports)
            job.total_targets = len(set(target_ips))
            storage.save_scan_job(job)

        last_persist = [time.time()]

        def on_progress(done: int, total: int, open_cnt: int, stage: str) -> None:
            if not job:
                return
            job.processed_targets = done
            job.total_targets = total
            job.open_ports_found = open_cnt
            job.stage = stage
            now_t = time.time()
            if now_t - last_persist[0] >= 1.0 or done >= total:
                storage.save_scan_job(job)
                last_persist[0] = now_t

        try:
            open_results = await scan_targets_async(
                ips=target_ips,
                ports=ports,
                concurrency=req.rate_limit_concurrency,
                timeout_sec=req.timeout_sec,
                allow_loopback=True,
                rate_pps=req.rate_pps,
                chunk_size=req.chunk_size,
                on_progress=on_progress,
                cancel_event=cancel_event,
            )
        except ScopeGuardError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if cancel_event and cancel_event.is_set():
            if job:
                job.status = "CANCELLED"
                job.stage = "CANCELLED"
                job.completed_at = _utc_now_iso()
                storage.save_scan_job(job)
            return {"status": "cancelled", "job": job.model_dump() if job else None}

        scanned_set = set(target_ips)
        assets_scanned = len(scanned_set)
        if req.custom_targets or req.target_tier != "ALL":
            for prev in previous_findings:
                if prev.public_ip not in scanned_set:
                    findings.append(prev)
            assets_scanned = max(storage.count_targets(), len(scanned_set))

        if job:
            job.stage = "CORRELATING_AND_SAVING"
            storage.save_scan_job(job)

        for res in open_results:
            asset = reg_by_ip.get(res.ip) or CloudAsset(
                asset_id=f"custom-{res.ip}",
                cloud_provider=CloudProvider.CUSTOM,
                account_or_vdc="manual-target",
                region="external",
                resource_name=res.ip,
                resource_type="Custom Endpoint",
                public_ip=res.ip,
                owner="secops@company.co.th",
                team="Security Operations",
                firewall_ref="external-edge",
                changed_by="on-demand-scan",
            )
            findings.append(risk_engine.evaluate(scan_id, asset, res, previous_open_keys=prev_open_keys))
    else:
        inventory = get_demo_cloud_inventory()
        selected = {p.lower() for p in req.providers}
        filtered = [
            (asset, results)
            for asset, results in inventory
            if asset.cloud_provider.value.lower() in selected
        ]
        assets_scanned = len(filtered)
        for asset, results in filtered:
            for res in results:
                findings.append(risk_engine.evaluate(scan_id, asset, res, previous_open_keys=prev_open_keys))

    completed_at = _utc_now_iso()
    drift_events = risk_engine.compute_drift(scan_id, previous_findings, findings)
    summary = _build_summary(
        scan_id=scan_id,
        started_at=started_at,
        completed_at=completed_at,
        mode=req.mode,
        providers=req.providers,
        assets_scanned=assets_scanned,
        findings=findings,
        new_drift_count=len([e for e in drift_events if e.event_type == "PORT_OPENED"]),
    )
    storage.save_scan(summary, findings, drift_events)
    await _dispatch_alerts_if_needed(scan_id, findings)

    if job:
        job.status = "COMPLETED"
        job.stage = "COMPLETED"
        job.processed_targets = job.total_targets
        job.open_ports_found = summary.open_findings
        job.scan_id = scan_id
        job.completed_at = completed_at
        storage.save_scan_job(job)

    return {
        "summary": summary.model_dump(),
        "findings": [f.model_dump() for f in findings[:200]],
        "drift_events": [e.model_dump() for e in drift_events[:50]],
    }


@app.post("/api/scans/run")
async def run_scan(
    req: ScanRequest,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    est_targets = len(req.custom_targets) if req.custom_targets else storage.count_targets()
    try:
        resolved_ports, norm_profile = resolve_scan_ports(
            port_profile=req.port_profile,
            custom_ports=req.custom_ports,
            explicit_ports=req.ports,
            risk_rule_ports=risk_engine.get_default_scan_ports(),
            target_count=max(1, est_targets),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    _audit(
        admin.username,
        admin.role.value,
        "SCAN_STARTED",
        target=f"{est_targets} IPs",
        request=request,
        details=f"mode={req.mode}, tier={req.target_tier}, profile={norm_profile}({len(resolved_ports)}p), rate={req.rate_pps}pps",
    )
    should_run_bg = req.async_job or (req.mode == "live_tcp" and (est_targets > 25 or len(resolved_ports) > 100))

    if should_run_bg:
        caps = detect_scanner_capabilities()
        job_id = f"JOB-{uuid.uuid4().hex[:8].upper()}"
        job = ScanJobStatus(
            job_id=job_id,
            status="QUEUED",
            stage="QUEUED",
            mode=req.mode,
            engine_used=caps["preferred_engine"],
            providers=req.providers,
            target_tier=req.target_tier,
            port_profile=norm_profile,
            ports_count=len(resolved_ports),
            total_targets=est_targets,
            processed_targets=0,
            open_ports_found=0,
            rate_pps=req.rate_pps,
            started_at=_utc_now_iso(),
        )
        storage.save_scan_job(job)
        cancel_ev = asyncio.Event()
        _active_job_cancel_events[job_id] = cancel_ev

        async def _runner() -> None:
            try:
                await execute_scan(req, job=job, cancel_event=cancel_ev, actor_username=admin.username, actor_role=admin.role.value)
            except Exception as exc:
                job.status = "FAILED"
                job.stage = "FAILED"
                job.error = str(exc)
                job.completed_at = _utc_now_iso()
                storage.save_scan_job(job)
            finally:
                _active_job_tasks.pop(job_id, None)
                _active_job_cancel_events.pop(job_id, None)

        _active_job_tasks[job_id] = asyncio.create_task(_runner())
        return {"status": "started", "job": job.model_dump()}

    if not should_run_bg:
        caps = detect_scanner_capabilities()
        job = ScanJobStatus(
            job_id=f"JOB-{uuid.uuid4().hex[:8].upper()}",
            status="RUNNING",
            stage="RUNNING",
            mode=req.mode,
            engine_used=caps["preferred_engine"],
            providers=req.providers,
            target_tier=req.target_tier,
            port_profile=norm_profile,
            ports_count=len(resolved_ports),
            total_targets=est_targets,
            processed_targets=0,
            open_ports_found=0,
            rate_pps=req.rate_pps,
            started_at=_utc_now_iso(),
        )
        storage.save_scan_job(job)
        return await execute_scan(req, job=job, actor_username=admin.username, actor_role=admin.role.value)


@app.get("/api/scans/jobs/latest")
def get_latest_scan_job(_user: UserPublic = Depends(get_verified_user)) -> Dict:
    job = storage.get_latest_scan_job()
    return {"job": job.model_dump() if job else None}


@app.get("/api/scans/jobs/history")
def get_scan_jobs_history(limit: int = 10, _user: UserPublic = Depends(get_verified_user)) -> List[Dict]:
    return [j.model_dump() for j in storage.list_recent_scan_jobs(limit=min(limit, 50))]


@app.get("/api/scans/jobs/{job_id}")
def get_scan_job(job_id: str, _user: UserPublic = Depends(get_verified_user)) -> Dict:
    job = storage.get_scan_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return job.model_dump()


@app.post("/api/scans/jobs/{job_id}/cancel")
def cancel_scan_job(
    job_id: str,
    request: Request,
    admin: UserPublic = Depends(require_admin),
) -> Dict:
    ev = _active_job_cancel_events.get(job_id)
    if ev:
        ev.set()
    job = storage.get_scan_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    if job.status in ("QUEUED", "RUNNING"):
        job.status = "CANCELLED"
        job.stage = "CANCELLED"
        job.completed_at = _utc_now_iso()
        storage.save_scan_job(job)
    _audit(admin.username, admin.role.value, "SCAN_CANCELLED", target=job_id, request=request)
    return job.model_dump()
