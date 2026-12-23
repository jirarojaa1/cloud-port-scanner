from __future__ import annotations

import json
import math
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .models import (
    AlertConfig,
    AllowlistEntry,
    AuditLogEntry,
    CloudAsset,
    DriftEvent,
    FindingStatus,
    PortFinding,
    ScanJobStatus,
    ScanSummary,
    SchedulerConfig,
    ScopePolicy,
    SecurityPolicy,
    UserPublic,
    UserRole,
)


class Storage:
    """
    High-Scale SQLite storage layer with WAL mode, 64MB page cache, indexed lookup columns,
    batch upsert/save transactions, and server-side pagination for 10,000-100,000+ targets.
    """

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA cache_size=-64000;")
        conn.execute("PRAGMA temp_store=MEMORY;")
        conn.execute("PRAGMA busy_timeout=10000;")
        return conn

    def _ensure_column(self, conn: sqlite3.Connection, table: str, column: str, col_def: str) -> None:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    completed_at TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    providers_json TEXT NOT NULL,
                    assets_scanned INTEGER NOT NULL,
                    open_findings INTEGER NOT NULL,
                    critical_count INTEGER NOT NULL,
                    high_count INTEGER NOT NULL,
                    medium_count INTEGER NOT NULL,
                    low_count INTEGER NOT NULL,
                    new_drift_count INTEGER NOT NULL,
                    exposure_score INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    public_ip TEXT DEFAULT '',
                    port INTEGER DEFAULT 0,
                    service TEXT DEFAULT '',
                    severity TEXT DEFAULT 'MEDIUM',
                    status TEXT DEFAULT 'OPEN',
                    cloud_provider TEXT DEFAULT '',
                    is_new_drift INTEGER DEFAULT 0,
                    owner TEXT DEFAULT '',
                    resource_name TEXT DEFAULT '',
                    search_blob TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS drift_events (
                    event_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS allowlist (
                    id TEXT PRIMARY KEY,
                    ip TEXT NOT NULL,
                    port INTEGER NOT NULL,
                    cloud_provider TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    approved_by TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS targets (
                    asset_id TEXT PRIMARY KEY,
                    public_ip TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    cloud_provider TEXT DEFAULT 'INET Cloud',
                    tier TEXT DEFAULT 'STANDARD',
                    resource_name TEXT DEFAULT '',
                    owner TEXT DEFAULT '',
                    search_blob TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS kv_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scan_jobs (
                    job_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    started_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    must_change_password INTEGER NOT NULL DEFAULT 0,
                    totp_secret TEXT,
                    totp_pending_secret TEXT,
                    totp_enabled INTEGER NOT NULL DEFAULT 0,
                    last_totp_step INTEGER,
                    created_at TEXT NOT NULL,
                    last_login_at TEXT
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    log_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    actor_username TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL DEFAULT '',
                    ip_address TEXT NOT NULL DEFAULT '',
                    outcome TEXT NOT NULL DEFAULT 'SUCCESS',
                    details TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS alert_history (
                    dedup_key TEXT PRIMARY KEY,
                    last_sent_at TEXT NOT NULL
                );
                """
            )

            # Safe online migration for existing v1/v2 databases
            for col, cdef in [
                ("public_ip", "TEXT DEFAULT ''"),
                ("port", "INTEGER DEFAULT 0"),
                ("service", "TEXT DEFAULT ''"),
                ("severity", "TEXT DEFAULT 'MEDIUM'"),
                ("status", "TEXT DEFAULT 'OPEN'"),
                ("cloud_provider", "TEXT DEFAULT ''"),
                ("is_new_drift", "INTEGER DEFAULT 0"),
                ("owner", "TEXT DEFAULT ''"),
                ("resource_name", "TEXT DEFAULT ''"),
                ("search_blob", "TEXT DEFAULT ''"),
            ]:
                self._ensure_column(conn, "findings", col, cdef)

            for col, cdef in [
                ("cloud_provider", "TEXT DEFAULT 'INET Cloud'"),
                ("tier", "TEXT DEFAULT 'STANDARD'"),
                ("resource_name", "TEXT DEFAULT ''"),
                ("owner", "TEXT DEFAULT ''"),
                ("search_blob", "TEXT DEFAULT ''"),
            ]:
                self._ensure_column(conn, "targets", col, cdef)

            conn.executescript(
                """
                CREATE INDEX IF NOT EXISTS idx_findings_scan_status ON findings(scan_id, status, severity);
                CREATE INDEX IF NOT EXISTS idx_findings_provider ON findings(scan_id, cloud_provider);
                CREATE INDEX IF NOT EXISTS idx_findings_ip ON findings(scan_id, public_ip);
                CREATE INDEX IF NOT EXISTS idx_targets_ip ON targets(public_ip);
                CREATE INDEX IF NOT EXISTS idx_targets_provider_tier ON targets(cloud_provider, tier);
                CREATE INDEX IF NOT EXISTS idx_scan_jobs_started ON scan_jobs(started_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
                """
            )

            # Backfill search_blob/indexed columns if upgrading from v1/v2 DB
            empty_findings = conn.execute(
                "SELECT finding_id, payload_json FROM findings WHERE public_ip = '' LIMIT 5000"
            ).fetchall()
            if empty_findings:
                rows_to_update = []
                for row in empty_findings:
                    f = PortFinding.model_validate_json(row["payload_json"])
                    blob = self._finding_search_blob(f)
                    rows_to_update.append((
                        f.public_ip, f.port, f.service, f.severity.value, f.status.value,
                        f.cloud_provider, 1 if f.is_new_drift else 0, f.owner, f.resource_name, blob,
                        row["finding_id"],
                    ))
                conn.executemany(
                    """
                    UPDATE findings
                    SET public_ip=?, port=?, service=?, severity=?, status=?,
                        cloud_provider=?, is_new_drift=?, owner=?, resource_name=?, search_blob=?
                    WHERE finding_id=?
                    """,
                    rows_to_update,
                )

            empty_targets = conn.execute(
                "SELECT asset_id, payload_json FROM targets WHERE search_blob = '' LIMIT 5000"
            ).fetchall()
            if empty_targets:
                rows_to_update = []
                for row in empty_targets:
                    t = CloudAsset.model_validate_json(row["payload_json"])
                    rows_to_update.append((
                        t.cloud_provider.value, t.tier, t.resource_name, t.owner,
                        self._target_search_blob(t), row["asset_id"],
                    ))
                conn.executemany(
                    """
                    UPDATE targets
                    SET cloud_provider=?, tier=?, resource_name=?, owner=?, search_blob=?
                    WHERE asset_id=?
                    """,
                    rows_to_update,
                )

    @staticmethod
    def _finding_search_blob(f: PortFinding) -> str:
        return (
            f"{f.public_ip} {f.port} {f.resource_name} {f.service} {f.owner} "
            f"{f.team} {f.changed_by} {f.firewall_ref} {f.account_or_vdc} {f.cloud_provider}"
        ).lower()

    @staticmethod
    def _target_search_blob(t: CloudAsset) -> str:
        return (
            f"{t.public_ip} {t.resource_name} {t.cloud_provider.value} {t.region} "
            f"{t.account_or_vdc} {t.owner} {t.team} {t.firewall_ref} {t.tier}"
        ).lower()

    def save_scan(
        self,
        summary: ScanSummary,
        findings: List[PortFinding],
        drift_events: List[DriftEvent],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    summary.scan_id,
                    summary.started_at,
                    summary.completed_at,
                    summary.mode,
                    json.dumps(summary.providers),
                    summary.assets_scanned,
                    summary.open_findings,
                    summary.critical_count,
                    summary.high_count,
                    summary.medium_count,
                    summary.low_count,
                    summary.new_drift_count,
                    summary.exposure_score,
                ),
            )
            conn.execute("DELETE FROM findings WHERE scan_id = ?", (summary.scan_id,))
            if findings:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO findings (
                        finding_id, scan_id, payload_json, public_ip, port, service,
                        severity, status, cloud_provider, is_new_drift, owner, resource_name, search_blob
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            f.finding_id,
                            summary.scan_id,
                            f.model_dump_json(),
                            f.public_ip,
                            f.port,
                            f.service,
                            f.severity.value,
                            f.status.value,
                            f.cloud_provider,
                            1 if f.is_new_drift else 0,
                            f.owner,
                            f.resource_name,
                            self._finding_search_blob(f),
                        )
                        for f in findings
                    ],
                )
            if drift_events:
                conn.executemany(
                    "INSERT OR REPLACE INTO drift_events VALUES (?, ?, ?)",
                    [(ev.event_id, summary.scan_id, ev.model_dump_json()) for ev in drift_events],
                )

    def get_latest_scan(self) -> Optional[ScanSummary]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans ORDER BY completed_at DESC LIMIT 1").fetchone()
            if not row:
                return None
            return ScanSummary(
                scan_id=row["scan_id"],
                started_at=row["started_at"],
                completed_at=row["completed_at"],
                mode=row["mode"],
                providers=json.loads(row["providers_json"]),
                assets_scanned=row["assets_scanned"],
                open_findings=row["open_findings"],
                critical_count=row["critical_count"],
                high_count=row["high_count"],
                medium_count=row["medium_count"],
                low_count=row["low_count"],
                new_drift_count=row["new_drift_count"],
                exposure_score=row["exposure_score"],
            )

    def get_findings(self, scan_id: Optional[str] = None) -> List[PortFinding]:
        with self._connect() as conn:
            if not scan_id:
                latest = self.get_latest_scan()
                if not latest:
                    return []
                scan_id = latest.scan_id
            rows = conn.execute("SELECT payload_json FROM findings WHERE scan_id = ?", (scan_id,)).fetchall()
            return [PortFinding.model_validate_json(r["payload_json"]) for r in rows]

    def query_findings_paginated(
        self,
        page: int = 1,
        page_size: int = 50,
        search: str = "",
        provider: str = "All",
        severity: str = "All",
        status: str = "OPEN",
        drift_only: bool = False,
        scan_id: Optional[str] = None,
    ) -> Dict:
        page = max(1, page)
        page_size = max(1, min(page_size, 500))
        with self._connect() as conn:
            if not scan_id:
                latest = self.get_latest_scan()
                if not latest:
                    return {"items": [], "total": 0, "page": page, "page_size": page_size, "total_pages": 1}
                scan_id = latest.scan_id

            clauses = ["scan_id = ?"]
            params: List = [scan_id]
            if provider and provider != "All":
                clauses.append("LOWER(cloud_provider) = LOWER(?)")
                params.append(provider)
            if severity and severity != "All":
                clauses.append("UPPER(severity) = UPPER(?)")
                params.append(severity)
            if status and status != "All":
                clauses.append("UPPER(status) = UPPER(?)")
                params.append(status)
            if drift_only:
                clauses.append("is_new_drift = 1")
            if search.strip():
                clauses.append("search_blob LIKE ?")
                params.append(f"%{search.strip().lower()}%")

            where_sql = " AND ".join(clauses)
            total = int(conn.execute(f"SELECT COUNT(*) FROM findings WHERE {where_sql}", params).fetchone()[0])
            offset = (page - 1) * page_size
            order_sql = (
                "CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END ASC, "
                "is_new_drift DESC, public_ip ASC, port ASC"
            )
            rows = conn.execute(
                f"SELECT payload_json FROM findings WHERE {where_sql} ORDER BY {order_sql} LIMIT ? OFFSET ?",
                params + [page_size, offset],
            ).fetchall()
            items = [PortFinding.model_validate_json(r["payload_json"]).model_dump() for r in rows]
            return {
                "items": items,
                "total": total,
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, math.ceil(total / page_size)),
            }

    def get_dashboard_stats(self, scan_id: Optional[str] = None) -> Dict:
        """Fast SQL aggregation for KPI cards & charts even with 100,000+ rows."""
        with self._connect() as conn:
            if not scan_id:
                latest = self.get_latest_scan()
                scan_id = latest.scan_id if latest else None

            total_targets = int(conn.execute("SELECT COUNT(*) FROM targets").fetchone()[0])
            critical_targets = int(
                conn.execute("SELECT COUNT(*) FROM targets WHERE tier = 'CRITICAL'").fetchone()[0]
            )
            provider_target_count = int(
                conn.execute("SELECT COUNT(DISTINCT cloud_provider) FROM targets").fetchone()[0]
            )

            if not scan_id:
                return {
                    "open_total": 0,
                    "critical": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "new_drift": 0,
                    "exposure_score": 100,
                    "total_targets": total_targets,
                    "critical_targets": critical_targets,
                    "provider_count": provider_target_count,
                    "by_provider": [],
                    "top_services": [],
                }

            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS open_total,
                    SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS crit,
                    SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high,
                    SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) AS med,
                    SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END) AS low,
                    SUM(CASE WHEN is_new_drift = 1 THEN 1 ELSE 0 END) AS drift
                FROM findings
                WHERE scan_id = ? AND status = 'OPEN'
                """,
                (scan_id,),
            ).fetchone()

            crit = int(agg["crit"] or 0)
            high = int(agg["high"] or 0)
            med = int(agg["med"] or 0)
            low = int(agg["low"] or 0)
            penalty = crit * 14 + high * 7 + med * 3 + low * 1
            score = max(0, 100 - min(penalty, 100))

            prov_rows = conn.execute(
                """
                SELECT
                    cloud_provider,
                    COUNT(*) AS total,
                    SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS crit,
                    SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high
                FROM findings
                WHERE scan_id = ? AND status = 'OPEN'
                GROUP BY cloud_provider
                """,
                (scan_id,),
            ).fetchall()
            by_provider = {
                r["cloud_provider"]: {
                    "provider": r["cloud_provider"],
                    "total": int(r["total"]),
                    "critical": int(r["crit"] or 0),
                    "high": int(r["high"] or 0),
                }
                for r in prov_rows
            }

            svc_rows = conn.execute(
                """
                SELECT service, port, severity, COUNT(*) AS cnt
                FROM findings
                WHERE scan_id = ? AND status = 'OPEN'
                GROUP BY service, port, severity
                ORDER BY
                    CASE severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END ASC,
                    cnt DESC
                LIMIT 6
                """,
                (scan_id,),
            ).fetchall()

            return {
                "open_total": int(agg["open_total"] or 0),
                "critical": crit,
                "high": high,
                "medium": med,
                "low": low,
                "new_drift": int(agg["drift"] or 0),
                "exposure_score": score,
                "total_targets": total_targets,
                "critical_targets": critical_targets,
                "provider_count": provider_target_count,
                "by_provider": [
                    by_provider.get(p, {"provider": p, "total": 0, "critical": 0, "high": 0})
                    for p in ("INET Cloud", "AWS", "GCP", "Azure", "Custom")
                ],
                "top_services": [
                    {"service": r["service"], "port": int(r["port"]), "severity": r["severity"], "count": int(r["cnt"])}
                    for r in svc_rows
                ],
            }

    def update_finding_status(self, finding_id: str, new_status: FindingStatus) -> Optional[PortFinding]:
        with self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            finding = PortFinding.model_validate_json(row["payload_json"])
            finding.status = new_status
            if new_status != FindingStatus.OPEN:
                finding.is_new_drift = False
            conn.execute(
                "UPDATE findings SET payload_json = ?, status = ?, is_new_drift = ? WHERE finding_id = ?",
                (finding.model_dump_json(), finding.status.value, 1 if finding.is_new_drift else 0, finding_id),
            )
            return finding

    def get_drift_events(self, limit: int = 50) -> List[DriftEvent]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM drift_events ORDER BY rowid DESC LIMIT ?", (limit,)
            ).fetchall()
            return [DriftEvent.model_validate_json(r["payload_json"]) for r in rows]

    def list_allowlist(self) -> List[AllowlistEntry]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM allowlist ORDER BY id").fetchall()
            return [AllowlistEntry(**dict(r)) for r in rows]

    def upsert_allowlist(self, entry: AllowlistEntry) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO allowlist VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    entry.id,
                    entry.ip,
                    entry.port,
                    entry.cloud_provider,
                    entry.reason,
                    entry.approved_by,
                    entry.expires_at,
                ),
            )

    def delete_allowlist(self, entry_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM allowlist WHERE id = ?", (entry_id,))
            return cur.rowcount > 0

    # ---------------- High-Scale Targets ----------------

    def count_targets(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM targets").fetchone()[0])

    def list_targets(self, providers: Optional[Sequence[str]] = None, tier: str = "ALL") -> List[CloudAsset]:
        with self._connect() as conn:
            clauses = ["1=1"]
            params: List = []
            if providers:
                placeholders = ",".join("?" for _ in providers)
                clauses.append(f"LOWER(cloud_provider) IN ({placeholders})")
                params.extend(p.lower() for p in providers)
            if tier and tier != "ALL":
                clauses.append("UPPER(tier) = UPPER(?)")
                params.append(tier)
            where_sql = " AND ".join(clauses)
            rows = conn.execute(
                f"SELECT payload_json FROM targets WHERE {where_sql} ORDER BY rowid DESC", params
            ).fetchall()
            return [CloudAsset.model_validate_json(r["payload_json"]) for r in rows]

    def query_targets_paginated(
        self,
        page: int = 1,
        page_size: int = 50,
        search: str = "",
        provider: str = "All",
        tier: str = "ALL",
    ) -> Dict:
        page = max(1, page)
        page_size = max(1, min(page_size, 500))
        with self._connect() as conn:
            clauses = ["1=1"]
            params: List = []
            if provider and provider != "All":
                clauses.append("LOWER(cloud_provider) = LOWER(?)")
                params.append(provider)
            if tier and tier != "ALL":
                clauses.append("UPPER(tier) = UPPER(?)")
                params.append(tier)
            if search.strip():
                clauses.append("search_blob LIKE ?")
                params.append(f"%{search.strip().lower()}%")
            where_sql = " AND ".join(clauses)
            total = int(conn.execute(f"SELECT COUNT(*) FROM targets WHERE {where_sql}", params).fetchone()[0])
            offset = (page - 1) * page_size
            rows = conn.execute(
                f"SELECT payload_json FROM targets WHERE {where_sql} ORDER BY rowid DESC LIMIT ? OFFSET ?",
                params + [page_size, offset],
            ).fetchall()
            items = [CloudAsset.model_validate_json(r["payload_json"]).model_dump() for r in rows]
            return {
                "items": items,
                "total": total,
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, math.ceil(total / page_size)),
            }

    def upsert_target(self, asset: CloudAsset) -> None:
        self.upsert_targets_batch([asset])

    def upsert_targets_batch(self, assets: Sequence[CloudAsset]) -> int:
        if not assets:
            return 0
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO targets (
                    asset_id, public_ip, payload_json, cloud_provider, tier, resource_name, owner, search_blob
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        a.asset_id,
                        a.public_ip,
                        a.model_dump_json(),
                        a.cloud_provider.value,
                        a.tier,
                        a.resource_name,
                        a.owner,
                        self._target_search_blob(a),
                    )
                    for a in assets
                ],
            )
            return len(assets)

    def delete_target(self, asset_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM targets WHERE asset_id = ?", (asset_id,))
            return cur.rowcount > 0

    def delete_targets_by_provider(self, provider: str) -> int:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM targets WHERE LOWER(cloud_provider) = LOWER(?)", (provider,))
            return cur.rowcount

    # ---------------- Scheduler & Background Scan Jobs ----------------

    def get_scheduler_config(self) -> SchedulerConfig:
        with self._connect() as conn:
            row = conn.execute("SELECT value_json FROM kv_settings WHERE key = 'scheduler'").fetchone()
            if not row:
                return SchedulerConfig()
            return SchedulerConfig.model_validate_json(row["value_json"])

    def save_scheduler_config(self, cfg: SchedulerConfig) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO kv_settings VALUES ('scheduler', ?)",
                (cfg.model_dump_json(),),
            )

    def save_scan_job(self, job: ScanJobStatus) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO scan_jobs (job_id, payload_json, started_at) VALUES (?, ?, ?)",
                (job.job_id, job.model_dump_json(), job.started_at),
            )

    def get_scan_job(self, job_id: str) -> Optional[ScanJobStatus]:
        with self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM scan_jobs WHERE job_id = ?", (job_id,)).fetchone()
            return ScanJobStatus.model_validate_json(row["payload_json"]) if row else None

    def get_latest_scan_job(self) -> Optional[ScanJobStatus]:
        with self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM scan_jobs ORDER BY started_at DESC LIMIT 1").fetchone()
            return ScanJobStatus.model_validate_json(row["payload_json"]) if row else None

    def list_recent_scan_jobs(self, limit: int = 10) -> List[ScanJobStatus]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT payload_json FROM scan_jobs ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [ScanJobStatus.model_validate_json(r["payload_json"]) for r in rows]

    # ---------------- Users & Sessions ----------------

    @staticmethod
    def _row_to_user_public(row: sqlite3.Row) -> UserPublic:
        return UserPublic(
            user_id=row["user_id"],
            username=row["username"],
            display_name=row["display_name"],
            role=UserRole(row["role"]),
            is_active=bool(row["is_active"]),
            must_change_password=bool(row["must_change_password"]),
            totp_enabled=bool(row["totp_enabled"]),
            created_at=row["created_at"],
            last_login_at=row["last_login_at"],
        )

    def count_users(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])

    def count_active_admins(self) -> int:
        with self._connect() as conn:
            return int(
                conn.execute("SELECT COUNT(*) FROM users WHERE role = 'ADMIN' AND is_active = 1").fetchone()[0]
            )

    def list_users(self) -> List[UserPublic]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
            return [self._row_to_user_public(r) for r in rows]

    def get_user_record_by_username(self, username: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE LOWER(username) = LOWER(?)", (username.strip(),)).fetchone()
            return dict(row) if row else None

    def get_user_record_by_id(self, user_id: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            return dict(row) if row else None

    def create_user(
        self,
        user_id: str,
        username: str,
        display_name: str,
        role: UserRole,
        password_hash: str,
        created_at: str,
        must_change_password: bool = False,
    ) -> UserPublic:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO users (
                    user_id, username, display_name, role, password_hash,
                    is_active, must_change_password, totp_enabled, created_at
                ) VALUES (?, ?, ?, ?, ?, 1, ?, 0, ?)
                """,
                (
                    user_id,
                    username.strip().lower(),
                    display_name.strip() or username.strip(),
                    role.value,
                    password_hash,
                    1 if must_change_password else 0,
                    created_at,
                ),
            )
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            return self._row_to_user_public(row)

    def update_user_fields(self, user_id: str, **fields) -> Optional[UserPublic]:
        allowed = {
            "display_name",
            "role",
            "password_hash",
            "is_active",
            "must_change_password",
            "totp_secret",
            "totp_pending_secret",
            "totp_enabled",
            "last_totp_step",
            "last_login_at",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        if not updates:
            rec = self.get_user_record_by_id(user_id)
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
            ) if rec else None

        cols = ", ".join(f"{k} = ?" for k in updates.keys())
        vals = list(updates.values()) + [user_id]
        with self._connect() as conn:
            conn.execute(f"UPDATE users SET {cols} WHERE user_id = ?", vals)
            row = conn.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()
            return self._row_to_user_public(row) if row else None

    def delete_user(self, user_id: str) -> bool:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            cur = conn.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
            return cur.rowcount > 0

    def create_session(self, token_hash: str, user_id: str, kind: str, expires_at: str, created_at: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO sessions VALUES (?, ?, ?, ?, ?)",
                (token_hash, user_id, kind, expires_at, created_at),
            )

    def get_session(self, token_hash: str, kind: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE token_hash = ? AND kind = ?",
                (token_hash, kind),
            ).fetchone()
            return dict(row) if row else None

    def delete_session(self, token_hash: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_user_sessions(self, user_id: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))

    # ---------------- Enterprise Policies, Audit Logs, Alerts & Retention ----------------

    def get_scope_policy(self, default_file: Optional[Path] = None) -> ScopePolicy:
        with self._connect() as conn:
            row = conn.execute("SELECT value_json FROM kv_settings WHERE key = 'scope_policy'").fetchone()
            if row:
                return ScopePolicy.model_validate_json(row["value_json"])
        if default_file and default_file.exists():
            try:
                return ScopePolicy.model_validate_json(default_file.read_text(encoding="utf-8"))
            except Exception:
                pass
        return ScopePolicy()

    def save_scope_policy(self, policy: ScopePolicy) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO kv_settings VALUES ('scope_policy', ?)",
                (policy.model_dump_json(),),
            )

    def get_security_policy(self) -> SecurityPolicy:
        with self._connect() as conn:
            row = conn.execute("SELECT value_json FROM kv_settings WHERE key = 'security_policy'").fetchone()
            if row:
                return SecurityPolicy.model_validate_json(row["value_json"])
            return SecurityPolicy()

    def save_security_policy(self, policy: SecurityPolicy) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO kv_settings VALUES ('security_policy', ?)",
                (policy.model_dump_json(),),
            )

    def get_alert_config(self) -> AlertConfig:
        with self._connect() as conn:
            row = conn.execute("SELECT value_json FROM kv_settings WHERE key = 'alert_config'").fetchone()
            if row:
                return AlertConfig.model_validate_json(row["value_json"])
            return AlertConfig()

    def save_alert_config(self, cfg: AlertConfig) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO kv_settings VALUES ('alert_config', ?)",
                (cfg.model_dump_json(),),
            )

    def get_recent_alert_keys(self) -> Dict[str, str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT dedup_key, last_sent_at FROM alert_history").fetchall()
            return {r["dedup_key"]: r["last_sent_at"] for r in rows}

    def mark_alerts_sent(self, keys: Sequence[str]) -> None:
        if not keys:
            return
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            conn.executemany(
                "INSERT OR REPLACE INTO alert_history (dedup_key, last_sent_at) VALUES (?, ?)",
                [(k, now_iso) for k in keys],
            )

    def append_audit_log(
        self,
        actor_username: str,
        actor_role: str,
        action: str,
        target: str = "",
        ip_address: str = "",
        outcome: str = "SUCCESS",
        details: str = "",
    ) -> AuditLogEntry:
        entry = AuditLogEntry(
            log_id=f"AUD-{uuid.uuid4().hex[:10].upper()}",
            timestamp=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            actor_username=actor_username,
            actor_role=actor_role,
            action=action,
            target=target[:200],
            ip_address=ip_address[:64],
            outcome=outcome,
            details=details[:400],
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    log_id, timestamp, actor_username, actor_role, action, target, ip_address, outcome, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.log_id,
                    entry.timestamp,
                    entry.actor_username,
                    entry.actor_role,
                    entry.action,
                    entry.target,
                    entry.ip_address,
                    entry.outcome,
                    entry.details,
                ),
            )
        return entry

    def query_audit_logs_paginated(
        self,
        page: int = 1,
        page_size: int = 50,
        search: str = "",
        action: str = "All",
    ) -> Dict:
        page = max(1, page)
        page_size = max(1, min(page_size, 200))
        with self._connect() as conn:
            clauses = ["1=1"]
            params: List = []
            if action and action != "All":
                clauses.append("action = ?")
                params.append(action)
            if search.strip():
                like = f"%{search.strip().lower()}%"
                clauses.append("(LOWER(actor_username) LIKE ? OR LOWER(action) LIKE ? OR LOWER(target) LIKE ? OR LOWER(details) LIKE ?)")
                params.extend([like, like, like, like])
            where_sql = " AND ".join(clauses)
            total = int(conn.execute(f"SELECT COUNT(*) FROM audit_logs WHERE {where_sql}", params).fetchone()[0])
            offset = (page - 1) * page_size
            rows = conn.execute(
                f"SELECT * FROM audit_logs WHERE {where_sql} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
                params + [page_size, offset],
            ).fetchall()
            items = [AuditLogEntry(**dict(r)).model_dump() for r in rows]
            return {
                "items": items,
                "total": total,
                "page": page,
                "page_size": page_size,
                "total_pages": max(1, math.ceil(total / page_size)),
            }

    def list_audit_logs_for_export(self, limit: int = 10000) -> List[AuditLogEntry]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            return [AuditLogEntry(**dict(r)) for r in rows]

    def cleanup_old_data(self, retention_days: int = 30) -> Dict:
        """Purge expired sessions, historical scans/findings/jobs beyond retention_days, and checkpoint WAL."""
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat().replace("+00:00", "Z")
        cutoff_iso = (now - timedelta(days=max(7, retention_days))).isoformat().replace("+00:00", "Z")
        audit_cutoff_iso = (now - timedelta(days=max(90, retention_days * 3))).isoformat().replace("+00:00", "Z")
        alert_cutoff_iso = (now - timedelta(days=7)).isoformat().replace("+00:00", "Z")

        with self._connect() as conn:
            expired_sessions = conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now_iso,)).rowcount

            latest_row = conn.execute(
                "SELECT scan_id FROM scans ORDER BY completed_at DESC LIMIT 1"
            ).fetchone()
            latest_id = latest_row["scan_id"] if latest_row else ""
            old_scan_rows = conn.execute(
                "SELECT scan_id FROM scans WHERE completed_at < ? AND scan_id != ?",
                (cutoff_iso, latest_id),
            ).fetchall()
            old_scan_ids = [r["scan_id"] for r in old_scan_rows]

            deleted_findings = 0
            deleted_drift = 0
            for sid in old_scan_ids:
                deleted_findings += conn.execute("DELETE FROM findings WHERE scan_id = ?", (sid,)).rowcount
                deleted_drift += conn.execute("DELETE FROM drift_events WHERE scan_id = ?", (sid,)).rowcount
                conn.execute("DELETE FROM scans WHERE scan_id = ?", (sid,))

            deleted_jobs = conn.execute("DELETE FROM scan_jobs WHERE started_at < ?", (cutoff_iso,)).rowcount
            deleted_alerts = conn.execute("DELETE FROM alert_history WHERE last_sent_at < ?", (alert_cutoff_iso,)).rowcount
            deleted_audit = conn.execute("DELETE FROM audit_logs WHERE timestamp < ?", (audit_cutoff_iso,)).rowcount
            conn.commit()

            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                conn.execute("PRAGMA optimize;")
            except sqlite3.OperationalError:
                pass

        db_size_kb = round(self.db_path.stat().st_size / 1024, 1) if self.db_path.exists() else 0.0
        return {
            "retention_days": retention_days,
            "expired_sessions_removed": expired_sessions,
            "old_scans_removed": len(old_scan_ids),
            "old_findings_removed": deleted_findings,
            "old_drift_removed": deleted_drift,
            "old_jobs_removed": deleted_jobs,
            "old_alert_keys_removed": deleted_alerts,
            "old_audit_logs_removed": deleted_audit,
            "db_size_kb": db_size_kb,
            "ran_at": now_iso,
        }

