from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from .collectors.demo_seed import get_demo_cloud_inventory
from .models import (
    AllowlistEntry,
    BulkTargetsRequest,
    CloudAsset,
    CloudProvider,
    CreateTargetRequest,
    FindingStatus,
    PortFinding,
    RiskRule,
    ScanRequest,
    ScanSummary,
    SchedulerConfig,
    Severity,
)
from .risk_engine import RiskEngine
from .scanner import ScopeGuardError, scan_targets_async
from .storage import Storage


BASE_DIR = Path(__file__).resolve().parent.parent
CONFIG_DIR = BASE_DIR / "config"
DATA_DIR = BASE_DIR / "data"
STATIC_DIR = BASE_DIR / "static"

risk_engine = RiskEngine(
    rules_path=CONFIG_DIR / "risk_rules.json",
    allowlist_path=CONFIG_DIR / "allowlist.json",
)
storage = Storage(db_path=DATA_DIR / "sentinel.db")
_scheduler_task: Optional[asyncio.Task] = None


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sync_allowlist_to_engine() -> None:
    db_entries = storage.list_allowlist()
    if not db_entries and risk_engine.allowlist:
        for entry in risk_engine.allowlist:
            storage.upsert_allowlist(entry)
        db_entries = storage.list_allowlist()
    risk_engine.allowlist = db_entries


def _seed_initial_targets_if_empty() -> None:
    if storage.list_targets():
        return
    for asset, _ in get_demo_cloud_inventory():
        storage.upsert_target(asset)


def _run_demo_seed_if_empty() -> None:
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
        hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
        if len(hosts) > 256:
            raise ValueError(f"CIDR {val} exceeds safety limit of 256 IPs per entry (use /24 or smaller)")
        return [str(ip) for ip in hosts]
    ip_obj = ipaddress.ip_address(val)
    if ip_obj.is_multicast or ip_obj.is_unspecified:
        raise ValueError(f"Unsupported non-unicast IP: {val}")
    return [str(ip_obj)]


async def _scheduler_loop() -> None:
    """Background polling loop that runs scheduled port scans according to SchedulerConfig."""
    while True:
        try:
            await asyncio.sleep(30)
            cfg = storage.get_scheduler_config()
            if not cfg.enabled:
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


app = FastAPI(
    title="CloudPort Sentinel API",
    description="Public Cloud Port & Exposure Risk Scanner supporting INET Cloud, AWS, GCP, and Azure",
    version="1.1.0",
    lifespan=lifespan,
)


class StatusUpdatePayload(BaseModel):
    status: FindingStatus


@app.get("/", response_class=HTMLResponse)
def serve_dashboard():
    index_file = STATIC_DIR / "index.html"
    if index_file.exists():
        return FileResponse(index_file)
    return HTMLResponse("<h1>CloudPort Sentinel API is running. Place dashboard at static/index.html.</h1>")


@app.get("/api/overview")
def get_overview() -> Dict:
    _run_demo_seed_if_empty()
    latest = storage.get_latest_scan()
    findings = storage.get_findings()
    drift = storage.get_drift_events(limit=30)
    allowlist = storage.list_allowlist()
    targets = storage.list_targets()
    scheduler = storage.get_scheduler_config()

    if latest:
        latest = _build_summary(
            scan_id=latest.scan_id,
            started_at=latest.started_at,
            completed_at=latest.completed_at,
            mode=latest.mode,
            providers=latest.providers,
            assets_scanned=len(targets) or latest.assets_scanned,
            findings=findings,
            new_drift_count=sum(1 for f in findings if f.is_new_drift and f.status == FindingStatus.OPEN),
        )

    return {
        "summary": latest.model_dump() if latest else None,
        "findings": [f.model_dump() for f in findings],
        "drift_events": [e.model_dump() for e in drift],
        "allowlist": [a.model_dump() for a in allowlist],
        "rules": [r.model_dump() for r in sorted(risk_engine.rules_by_port.values(), key=lambda x: x.port)],
        "targets": [t.model_dump() for t in targets],
        "scheduler": scheduler.model_dump(),
    }


@app.get("/api/targets")
def list_targets() -> List[Dict]:
    _seed_initial_targets_if_empty()
    return [t.model_dump() for t in storage.list_targets()]


@app.post("/api/targets")
def create_target(req: CreateTargetRequest) -> Dict:
    try:
        ips = _expand_ip_or_cidr(req.public_ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    created: List[Dict] = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    for ip in ips:
        asset_id = f"tgt-{uuid.uuid4().hex[:8]}"
        asset = CloudAsset(
            asset_id=asset_id,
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
        )
        storage.upsert_target(asset)
        created.append(asset.model_dump())

    return {"added_count": len(created), "targets": created}


@app.post("/api/targets/bulk")
def create_targets_bulk(req: BulkTargetsRequest) -> Dict:
    """
    Accepts newline-separated entries:
      203.154.82.50
      203.154.82.51,erp-api-01,somchai@company.co.th,INET Cloud
    """
    added: List[Dict] = []
    errors: List[str] = []
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    provider_lookup = {p.value.lower(): p for p in CloudProvider}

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

        try:
            ips = _expand_ip_or_cidr(ip_or_cidr)
        except ValueError as exc:
            errors.append(f"Line {line_no}: {exc}")
            continue

        for ip in ips:
            asset = CloudAsset(
                asset_id=f"tgt-{uuid.uuid4().hex[:8]}",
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
            )
            storage.upsert_target(asset)
            added.append(asset.model_dump())

    return {"added_count": len(added), "targets": added, "errors": errors}


@app.delete("/api/targets/{asset_id}")
def delete_target(asset_id: str) -> Dict:
    deleted = storage.delete_target(asset_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Target not found")
    return {"deleted": asset_id}


@app.get("/api/scheduler")
def get_scheduler() -> Dict:
    return storage.get_scheduler_config().model_dump()


@app.put("/api/scheduler")
def update_scheduler(cfg: SchedulerConfig) -> Dict:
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


@app.get("/api/findings")
def list_findings(
    provider: Optional[str] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
) -> List[Dict]:
    _run_demo_seed_if_empty()
    items = storage.get_findings()
    if provider and provider != "All":
        items = [f for f in items if f.cloud_provider.lower() == provider.lower()]
    if severity and severity != "All":
        items = [f for f in items if f.severity.value.lower() == severity.lower()]
    if status and status != "All":
        items = [f for f in items if f.status.value.lower() == status.lower()]
    return [f.model_dump() for f in items]


@app.patch("/api/findings/{finding_id}/status")
def patch_finding_status(finding_id: str, payload: StatusUpdatePayload) -> Dict:
    updated = storage.update_finding_status(finding_id, payload.status)
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found")
    return updated.model_dump()


@app.get("/api/allowlist")
def get_allowlist() -> List[Dict]:
    _sync_allowlist_to_engine()
    return [a.model_dump() for a in storage.list_allowlist()]


@app.post("/api/allowlist")
def add_allowlist(entry: AllowlistEntry) -> Dict:
    storage.upsert_allowlist(entry)
    _sync_allowlist_to_engine()
    for f in storage.get_findings():
        if f.public_ip == entry.ip and f.port == entry.port:
            storage.update_finding_status(f.finding_id, FindingStatus.ALLOWLISTED)
    return entry.model_dump()


@app.delete("/api/allowlist/{entry_id}")
def remove_allowlist(entry_id: str) -> Dict:
    deleted = storage.delete_allowlist(entry_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Allowlist entry not found")
    _sync_allowlist_to_engine()
    return {"deleted": entry_id}


@app.get("/api/rules")
def get_rules() -> List[Dict]:
    return [r.model_dump() for r in sorted(risk_engine.rules_by_port.values(), key=lambda x: x.port)]


@app.post("/api/rules")
def upsert_rule(rule: RiskRule) -> Dict:
    risk_engine.rules_by_port[rule.port] = rule
    return rule.model_dump()


async def execute_scan(req: ScanRequest) -> Dict:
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
        registered = storage.list_targets()
        reg_by_ip = {t.public_ip: t for t in registered}

        if req.custom_targets:
            target_ips = req.custom_targets
        else:
            selected = {p.lower() for p in req.providers}
            target_ips = [t.public_ip for t in registered if t.cloud_provider.value.lower() in selected]

        if not target_ips:
            raise HTTPException(status_code=400, detail="No target IPs found to scan")

        try:
            open_results = await scan_targets_async(
                ips=target_ips,
                ports=ports,
                concurrency=req.rate_limit_concurrency,
                timeout_sec=req.timeout_sec,
                allow_loopback=True,
            )
        except ScopeGuardError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        scanned_set = set(target_ips)
        assets_scanned = len(scanned_set)
        # Preserve findings for untouched IPs when doing a targeted single-IP/subset scan
        if req.custom_targets:
            for prev in previous_findings:
                if prev.public_ip not in scanned_set:
                    findings.append(prev)
            assets_scanned = max(len(reg_by_ip), len(scanned_set))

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
    return {
        "summary": summary.model_dump(),
        "findings": [f.model_dump() for f in findings],
        "drift_events": [e.model_dump() for e in drift_events],
    }


@app.post("/api/scans/run")
async def run_scan(req: ScanRequest) -> Dict:
    return await execute_scan(req)
