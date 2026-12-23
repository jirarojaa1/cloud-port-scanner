from __future__ import annotations

"""
Real-Time Alerting Engine (Slack, Microsoft Teams, Generic Webhook / LINE OA / SIEM)
with per-(IP:Port) cooldown deduplication and SSRF protection.
Built on Python 3.12 standard library (zero extra pip dependencies).
"""

import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Tuple

from .models import AlertConfig, PortFinding, Severity


SEV_RANK = {
    Severity.CRITICAL: 3,
    Severity.HIGH: 2,
    Severity.MEDIUM: 1,
    Severity.LOW: 0,
}

MIN_SEV_MAP = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 0,
}


def validate_webhook_url(url: str) -> str:
    cleaned = url.strip()
    if not cleaned:
        return ""
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "http"):
        raise ValueError("Webhook URL must start with https:// or http://")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("Webhook URL missing hostname")
    if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0", "169.254.169.254", "metadata.google.internal"):
        raise ValueError("Webhook URL pointing to localhost or cloud metadata is blocked")
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
            raise ValueError("Webhook URL pointing to loopback/link-local IP is blocked")
    except ValueError as exc:
        if "blocked" in str(exc):
            raise
    return cleaned


def build_alert_payload(
    channel_type: str,
    title: str,
    findings: List[PortFinding],
    scan_id: str,
) -> Dict:
    lines = []
    for f in findings[:15]:
        lines.append(
            f"• [{f.severity.value}] {f.cloud_provider} | {f.public_ip}:{f.port} ({f.service}) "
            f"| Resource: {f.resource_name} | Owner: {f.owner} | FW: {f.firewall_ref}"
        )
    if len(findings) > 15:
        lines.append(f"... และอีก {len(findings) - 15} รายการ (ตรวจสอบทั้งหมดบน CloudPort Sentinel Dashboard)")
    body_text = "\n".join(lines) if lines else "No open risky ports."

    ctype = channel_type.lower()
    if ctype == "slack":
        return {
            "text": f"🚨 {title}\nScan ID: `{scan_id}`\n{body_text}",
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": f"🚨 {title}"}},
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*Scan ID:* `{scan_id}` | *Total Alerts:* `{len(findings)}`"},
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"```{body_text}```"},
                },
            ],
        }
    if ctype == "teams":
        return {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": "D92D20",
            "summary": title,
            "sections": [
                {
                    "activityTitle": f"🚨 {title}",
                    "activitySubtitle": f"Scan ID: {scan_id} | Qualifying Exposures: {len(findings)}",
                    "text": body_text.replace("\n", "\n\n"),
                }
            ],
        }
    return {
        "event": "cloudport_sentinel_alert",
        "title": title,
        "scan_id": scan_id,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "count": len(findings),
        "findings": [
            {
                "finding_id": f.finding_id,
                "severity": f.severity.value,
                "cloud_provider": f.cloud_provider,
                "public_ip": f.public_ip,
                "port": f.port,
                "service": f.service,
                "resource_name": f.resource_name,
                "owner": f.owner,
                "firewall_ref": f.firewall_ref,
                "is_new_drift": f.is_new_drift,
            }
            for f in findings[:50]
        ],
    }


def send_webhook_sync(webhook_url: str, payload: Dict, timeout_sec: float = 6.0) -> Tuple[bool, str]:
    try:
        validated = validate_webhook_url(webhook_url)
    except ValueError as exc:
        return False, str(exc)

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        validated,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": "CloudPort-Sentinel/3.1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
            return (200 <= resp.status < 300), f"HTTP {resp.status}"
    except urllib.error.HTTPError as err:
        return False, f"HTTP {err.code}: {err.reason}"
    except Exception as exc:
        return False, str(exc)


def filter_alertable_findings(
    cfg: AlertConfig,
    findings: List[PortFinding],
    recent_alert_keys: Dict[str, str],
) -> List[PortFinding]:
    """Filter findings by min_severity, only_new_drift, and per-(IP:Port) cooldown."""
    if not cfg.enabled or not cfg.webhook_url.strip():
        return []
    min_rank = MIN_SEV_MAP.get(cfg.min_severity.upper(), 2)
    now = datetime.now(timezone.utc)
    cooldown = timedelta(minutes=max(5, cfg.cooldown_minutes))

    selected: List[PortFinding] = []
    for f in findings:
        if f.status.value != "OPEN":
            continue
        if SEV_RANK.get(f.severity, 0) < min_rank:
            continue
        if cfg.only_new_drift and not f.is_new_drift:
            continue
        dedup_key = f"{f.public_ip}:{f.port}"
        last_sent_iso = recent_alert_keys.get(dedup_key)
        if last_sent_iso:
            try:
                last_dt = datetime.fromisoformat(last_sent_iso.replace("Z", "+00:00"))
                if now - last_dt < cooldown:
                    continue
            except ValueError:
                pass
        selected.append(f)
    return selected
