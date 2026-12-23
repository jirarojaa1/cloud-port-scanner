from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import List, Optional

from .models import AllowlistEntry, CloudAsset, DriftEvent, FindingStatus, PortFinding, ScanSummary, SchedulerConfig


class Storage:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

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
                    payload_json TEXT NOT NULL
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
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS kv_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );
                """
            )

    def save_scan(
        self,
        summary: ScanSummary,
        findings: List[PortFinding],
        drift_events: List[DriftEvent],
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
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
            for f in findings:
                conn.execute(
                    "INSERT OR REPLACE INTO findings VALUES (?, ?, ?)",
                    (f.finding_id, summary.scan_id, f.model_dump_json()),
                )
            for ev in drift_events:
                conn.execute(
                    "INSERT OR REPLACE INTO drift_events VALUES (?, ?, ?)",
                    (ev.event_id, summary.scan_id, ev.model_dump_json()),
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

    def update_finding_status(self, finding_id: str, new_status: FindingStatus) -> Optional[PortFinding]:
        with self._connect() as conn:
            row = conn.execute("SELECT scan_id, payload_json FROM findings WHERE finding_id = ?", (finding_id,)).fetchone()
            if not row:
                return None
            finding = PortFinding.model_validate_json(row["payload_json"])
            finding.status = new_status
            conn.execute(
                "UPDATE findings SET payload_json = ? WHERE finding_id = ?",
                (finding.model_dump_json(), finding_id),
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

    def list_targets(self) -> List[CloudAsset]:
        with self._connect() as conn:
            rows = conn.execute("SELECT payload_json FROM targets ORDER BY rowid DESC").fetchall()
            return [CloudAsset.model_validate_json(r["payload_json"]) for r in rows]

    def upsert_target(self, asset: CloudAsset) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO targets VALUES (?, ?, ?)",
                (asset.asset_id, asset.public_ip, asset.model_dump_json()),
            )

    def delete_target(self, asset_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM targets WHERE asset_id = ?", (asset_id,))
            return cur.rowcount > 0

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


