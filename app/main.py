from __future__ import annotations

import asyncio
import contextlib
import csv
import io
import ipaddress
import os
import re
import time
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from pydantic import BaseModel

from .auth import (
    build_otpauth_uri,
    generate_session_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    verify_password,
    verify_totp_code,
)
from .collectors.demo_seed import get_demo_cloud_inventory
from .models import (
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
    Severity,
    UpdateUserRequest,
    UserPublic,
    UserRole,
    Verify2FARequest,
)
from .qrcode_svg import generate_qr_svg
from .risk_engine import RiskEngine
from .scanner import ScopeGuardError, detect_scanner_capabilities, scan_targets_async
from .storage import Storage


BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"

SESSION_COOKIE_NAME = "cp_session"
SESSION_TTL_HOURS = 12
MFA_PENDING_TTL_MINUTES = 5
MAX_CIDR_EXPAND = 65536  # Up to /16 per entry
USERNAME_RE = re.compile(r"^[a-zA-Z0-9._-]{3,40}$")

risk_engine = RiskEngine(
    rules_path=CONFIG_DIR / "risk_rules.json",
    allowlist_path=CONFIG_DIR / "allowlist.json",
)
storage = Storage(db_path=DATA_DIR / "sentinel.db")
_scheduler_task: Optional[asyncio.Task] = None
_active_job_tasks: Dict[str, asyncio.Task] = {}
_active_job_cancel_events: Dict[str, asyncio.Event] = {}

_failed_attempts: Dict[str, List[float]] = defaultdict(list)
MAX_AUTH_FAILURES = 8
LOCKOUT_WINDOW_SEC = 300


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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


def _expand_ip_or_cidr(raw_value: str) -> List[str]:
    val = raw_value.strip()
    if not val:
        raise ValueError("Empty IP address")
    if "/" in val:
        net = ipaddress.ip_network(val, strict=False)
        if net.num_addresses > MAX_CIDR_EXPAND:
            raise ValueError(f"CIDR {val} exceeds limit of /16 ({MAX_CIDR_EXPAND} IPs) per entry")
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        return [str(ip) for ip in hosts]
    ip_obj = ipaddress.ip_address(val)
    if ip_obj.is_multicast or ip_obj.is_unspecified:
        raise ValueError(f"Unsupported non-unicast IP: {val}")
    return [str(ip_obj)]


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


def require_admin(user: UserPublic = Depends(get_current_user)) -> UserPublic:
    if user.role != UserRole.ADMIN:
        raise HTTPException(status_code=403, detail="ต้องใช้สิทธิ์ Admin สำหรับดำเนินการนี้")
    return user


async def _scheduler_loop() -> None:
    """Background polling loop running scheduled high-scale scans according to SchedulerConfig."""
    while True:
        try:
            await asyncio.sleep(30)
            cfg = storage.get_scheduler_config()
            if not cfg.enabled:
                continue
            # Avoid overlapping with an already running scan job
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
    global _scheduler_task
    _run_demo_seed_if_empty()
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


app = FastAPI(
    title="CloudPort Sentinel API",
    description="High-Scale Public Cloud Port & Exposure Risk Scanner (10,000+ IPs) with 2FA & RBAC",
    version="3.0.0",
    lifespan=lifespan,
)


class StatusUpdatePayload(BaseModel):
    status: FindingStatus


@app.get("/api/health")
def health_check() -> Dict:
    return {"status": "ok", "version": "3.0.0"}


@app.get("/api/system/capabilities")
def get_system_capabilities(_user: UserPublic = Depends(get_current_user)) -> Dict:
    caps = detect_scanner_capabilities()
    latest_job = storage.get_latest_scan_job()
    return {
        **caps,
        "total_targets": storage.count_targets(),
        "latest_job": latest_job.model_dump() if latest_job else None,
    }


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
    client_ip = request.client.host if request.client else "unknown"
    rate_key = f"{client_ip}:{uname}"
    _check_rate_limit(rate_key)

    rec = storage.get_user_record_by_username(uname)
    if not rec or not verify_password(payload.password, rec["password_hash"]):
        _record_failure(rate_key)
        raise HTTPException(status_code=401, detail="ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง")
    if not rec["is_active"]:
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
        return {
            "status": "2fa_required",
            "mfa_token": mfa_token,
            "username": rec["username"],
        }

    storage.update_user_fields(rec["user_id"], last_login_at=_utc_now_iso())
    raw_token = _issue_session_cookie(request, response, rec["user_id"])
    updated = storage.get_user_record_by_id(rec["user_id"])
    return {"status": "ok", "token": raw_token, "user": _record_to_public(updated).model_dump()}


@app.post("/api/auth/verify-2fa")
def verify_2fa(payload: Verify2FARequest, request: Request, response: Response) -> Dict:
    client_ip = request.client.host if request.client else "unknown"
    rate_key = f"2fa:{client_ip}"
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
        raise HTTPException(status_code=401, detail="รหัส 2FA (6 หลัก) ไม่ถูกต้องหรือถูกใช้ไปแล้ว")

    _clear_failures(rate_key)
    storage.delete_session(sess["token_hash"])
    storage.update_user_fields(
        rec["user_id"],
        last_totp_step=matched_step,
        last_login_at=_utc_now_iso(),
    )
    raw_token = _issue_session_cookie(request, response, rec["user_id"])
    updated = storage.get_user_record_by_id(rec["user_id"])
    return {"status": "ok", "token": raw_token, "user": _record_to_public(updated).model_dump()}


@app.post("/api/auth/logout")
def logout(request: Request, response: Response) -> Dict:
    raw_token = _extract_session_token(request)
    if raw_token:
        storage.delete_session(hash_token(raw_token))
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "logged_out"}


@app.get("/api/auth/me")
def get_me(user: UserPublic = Depends(get_current_user)) -> Dict:
    return user.model_dump()


@app.post("/api/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    user: UserPublic = Depends(get_current_user),
) -> Dict:
    rec = storage.get_user_record_by_id(user.user_id)
    if not rec or not verify_password(payload.current_password, rec["password_hash"]):
        raise HTTPException(status_code=400, detail="รหัสผ่านเดิมไม่ถูกต้อง")
    updated = storage.update_user_fields(
        user.user_id,
        password_hash=hash_password(payload.new_password),
        must_change_password=0,
    )
    return {"status": "ok", "user": updated.model_dump()}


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
    return {"status": "2fa_enabled", "user": updated.model_dump()}


@app.post("/api/auth/2fa/disable")
def disable_2fa(
    payload: Disable2FARequest,
    user: UserPublic = Depends(get_current_user),
) -> Dict:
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
    return {"status": "2fa_disabled", "user": updated.model_dump()}


# ---------------- User Management Endpoints (Admin Only) ----------------


@app.get("/api/users")
def list_users(_admin: UserPublic = Depends(require_admin)) -> List[Dict]:
    return [u.model_dump() for u in storage.list_users()]


@app.post("/api/users")
def create_user(payload: CreateUserRequest, _admin: UserPublic = Depends(require_admin)) -> Dict:
    uname = payload.username.strip().lower()
    if not USERNAME_RE.match(uname):
        raise HTTPException(status_code=400, detail="Username ต้องเป็น a-z, 0-9, ., _, - ยาว 3-40 ตัวอักษร")
    if storage.get_user_record_by_username(uname):
        raise HTTPException(status_code=409, detail=f"Username '{uname}' มีอยู่ในระบบแล้ว")
    user = storage.create_user(
        user_id=f"usr-{uuid.uuid4().hex[:8]}",
        username=uname,
        display_name=payload.display_name.strip() or uname,
        role=payload.role,
        password_hash=hash_password(payload.password),
        created_at=_utc_now_iso(),
        must_change_password=True,
    )
    return user.model_dump()


@app.patch("/api/users/{user_id}")
def update_user(
    user_id: str,
    payload: UpdateUserRequest,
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
    if payload.display_name is not None:
        updates["display_name"] = payload.display_name.strip() or rec["username"]
    if payload.role is not None:
        updates["role"] = payload.role.value
    if payload.is_active is not None:
        updates["is_active"] = 1 if payload.is_active else 0
        if not payload.is_active:
            storage.delete_user_sessions(user_id)
    if payload.new_password:
        updates["password_hash"] = hash_password(payload.new_password)
        updates["must_change_password"] = 1
        storage.delete_user_sessions(user_id)
    if payload.reset_2fa:
        updates["totp_secret"] = None
        updates["totp_pending_secret"] = None
        updates["totp_enabled"] = 0
        updates["last_totp_step"] = None

    updated = storage.update_user_fields(user_id, **updates)
    return updated.model_dump()


@app.delete("/api/users/{user_id}")
def delete_user(user_id: str, admin: UserPublic = Depends(require_admin)) -> Dict:
    if user_id == admin.user_id:
        raise HTTPException(status_code=400, detail="ไม่สามารถลบบัญชีของตัวเองได้")
    rec = storage.get_user_record_by_id(user_id)
    if not rec:
        raise HTTPException(status_code=404, detail="ไม่พบผู้ใช้งาน")
    if rec["role"] == "ADMIN" and rec["is_active"] and storage.count_active_admins() <= 1:
        raise HTTPException(status_code=400, detail="ไม่สามารถลบ Admin คนสุดท้ายของระบบได้")
    storage.delete_user(user_id)
    return {"deleted": user_id}


# ---------------- High-Scale Dashboard & Paginated Endpoints ----------------


@app.get("/api/overview")
def get_overview(user: UserPublic = Depends(get_current_user)) -> Dict:
    """Lightweight overview engineered for 10,000-100,000+ targets using SQL stats + page 1 slices."""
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
        "scheduler": scheduler.model_dump(),
        "capabilities": caps,
        "latest_job": latest_job.model_dump() if latest_job else None,
    }
    if user.role == UserRole.ADMIN:
        payload["users"] = [u.model_dump() for u in storage.list_users()]
    return payload


@app.get("/api/targets/page")
def list_targets_paginated(
    page: int = 1,
    page_size: int = 50,
    search: str = "",
    provider: str = "All",
    tier: str = "ALL",
    _user: UserPublic = Depends(get_current_user),
) -> Dict:
    _seed_initial_targets_if_empty()
    return storage.query_targets_paginated(
        page=page,
        page_size=page_size,
        search=search,
        provider=provider,
        tier=tier,
    )


@app.get("/api/targets")
def list_targets(
    limit: int = 500,
    _user: UserPublic = Depends(get_current_user),
) -> List[Dict]:
    _seed_initial_targets_if_empty()
    return storage.query_targets_paginated(page=1, page_size=min(limit, 500))["items"]


@app.post("/api/targets")
def create_target(req: CreateTargetRequest, _admin: UserPublic = Depends(require_admin)) -> Dict:
    try:
        ips = _expand_ip_or_cidr(req.public_ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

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
                resource_name=req.resource_name.strip() or f"host-{ip}",
                resource_type=req.resource_type.strip() or "Public Endpoint",
                public_ip=ip,
                owner=req.owner.strip() or "unassigned@company.co.th",
                team=req.team.strip() or "Infra Ops",
                firewall_ref=req.firewall_ref.strip() or "edge-gw-default",
                changed_by=req.owner.strip() or "manual-entry",
                changed_at=now_str,
                tier=tier,
            )
        )

    added = storage.upsert_targets_batch(batch)
    return {
        "added_count": added,
        "total_targets": storage.count_targets(),
        "targets": [a.model_dump() for a in batch[:25]],
    }


@app.post("/api/targets/bulk")
def create_targets_bulk(req: BulkTargetsRequest, _admin: UserPublic = Depends(require_admin)) -> Dict:
    batch: List[CloudAsset] = []
    errors: List[str] = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    provider_lookup = {p.value.lower(): p for p in CloudProvider}
    default_tier = "CRITICAL" if req.default_tier.upper() == "CRITICAL" else "STANDARD"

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
            ips = _expand_ip_or_cidr(ip_or_cidr)
        except ValueError as exc:
            errors.append(f"Line {line_no}: {exc}")
            continue

        for ip in ips:
            batch.append(
                CloudAsset(
                    asset_id=f"tgt-{ip.replace('.', '-').replace(':', '-')}",
                    cloud_provider=provider,
                    account_or_vdc="manual-import",
                    region=req.default_region,
                    resource_name=resource_name or f"host-{ip}",
                    resource_type="Public Endpoint",
                    public_ip=ip,
                    owner=owner,
                    team=req.default_team,
                    firewall_ref="edge-gw-default",
                    changed_by=owner,
                    changed_at=now_str,
                    tier=tier,
                )
            )
            if len(batch) >= 10000:
                storage.upsert_targets_batch(batch)
                batch.clear()

    total_added = storage.upsert_targets_batch(batch)
    return {
        "added_count": total_added,
        "total_targets": storage.count_targets(),
        "targets": [a.model_dump() for a in batch[:25]],
        "errors": errors[:50],
    }


@app.delete("/api/targets/{asset_id}")
def delete_target(asset_id: str, _admin: UserPublic = Depends(require_admin)) -> Dict:
    deleted = storage.delete_target(asset_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Target not found")
    return {"deleted": asset_id, "total_targets": storage.count_targets()}


@app.get("/api/scheduler")
def get_scheduler(_user: UserPublic = Depends(get_current_user)) -> Dict:
    return storage.get_scheduler_config().model_dump()


@app.put("/api/scheduler")
def update_scheduler(cfg: SchedulerConfig, _admin: UserPublic = Depends(require_admin)) -> Dict:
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
    _user: UserPublic = Depends(get_current_user),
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
    _user: UserPublic = Depends(get_current_user),
):
    """Streaming CSV export directly from SQLite — handles 10,000+ findings cleanly."""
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
    _user: UserPublic = Depends(get_current_user),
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
    _admin: UserPublic = Depends(require_admin),
) -> Dict:
    updated = storage.update_finding_status(finding_id, payload.status)
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    return updated.model_dump()


@app.get("/api/allowlist")
def get_allowlist(_user: UserPublic = Depends(get_current_user)) -> List[Dict]:
    _sync_allowlist_to_engine()
    return [a.model_dump() for a in storage.list_allowlist()]


@app.post("/api/allowlist")
def add_allowlist(entry: AllowlistEntry, _admin: UserPublic = Depends(require_admin)) -> Dict:
    storage.upsert_allowlist(entry)
    _sync_allowlist_to_engine()
    for f in storage.get_findings():
        if f.public_ip == entry.ip and f.port == entry.port:
            storage.update_finding_status(f.finding_id, FindingStatus.ALLOWLISTED)
    return entry.model_dump()


@app.delete("/api/allowlist/{entry_id}")
def remove_allowlist(entry_id: str, _admin: UserPublic = Depends(require_admin)) -> Dict:
    deleted = storage.delete_allowlist(entry_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    _sync_allowlist_to_engine()
    return {"deleted": entry_id}


@app.get("/api/rules")
def get_rules(_user: UserPublic = Depends(get_current_user)) -> List[Dict]:
    return [r.model_dump() for r in sorted(risk_engine.rules_by_port.values(), key=lambda x: x.port)]


@app.post("/api/rules")
def upsert_rule(rule: RiskRule, _admin: UserPublic = Depends(require_admin)) -> Dict:
    risk_engine.rules_by_port[rule.port] = rule
    return rule.model_dump()


# ---------------- High-Scale Scan Execution & Background Jobs ----------------


async def execute_scan(
    req: ScanRequest,
    job: Optional[ScanJobStatus] = None,
    cancel_event: Optional[asyncio.Event] = None,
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
        ports = req.ports or risk_engine.get_default_scan_ports()
        registered = storage.list_targets(
            providers=None if req.custom_targets else req.providers,
            tier="ALL" if req.custom_targets else req.target_tier,
        )
        reg_by_ip = {t.public_ip: t for t in registered}

        target_ips = req.custom_targets if req.custom_targets else [t.public_ip for t in registered]
        if not target_ips:
            raise HTTPException(status_code=400, detail="ไม่พบ Public IP เป้าหมายสำหรับสแกน")

        if job:
            job.status = "RUNNING"
            job.stage = "DISCOVERY"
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
async def run_scan(req: ScanRequest, _admin: UserPublic = Depends(require_admin)) -> Dict:
    # Auto-switch to non-blocking background job for large scans (>25 IPs) or when async_job=True
    est_targets = len(req.custom_targets) if req.custom_targets else storage.count_targets()
    should_run_bg = req.async_job or (req.mode == "live_tcp" and est_targets > 25)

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
                await execute_scan(req, job=job, cancel_event=cancel_ev)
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

    return await execute_scan(req)


@app.get("/api/scans/jobs/latest")
def get_latest_scan_job(_user: UserPublic = Depends(get_current_user)) -> Dict:
    job = storage.get_latest_scan_job()
    return {"job": job.model_dump() if job else None}


@app.get("/api/scans/jobs/{job_id}")
def get_scan_job(job_id: str, _user: UserPublic = Depends(get_current_user)) -> Dict:
    job = storage.get_scan_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    return job.model_dump()


@app.post("/api/scans/jobs/{job_id}/cancel")
def cancel_scan_job(job_id: str, _admin: UserPublic = Depends(require_admin)) -> Dict:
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
    return job.model_dump()
