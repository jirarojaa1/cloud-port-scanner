from __future__ import annotations

"""
Selectable defensive Port Scan Profiles & Custom Port Range parser.
Supports single ports, ranges (e.g. "22,80,443,8000-8100"), safety guardrails,
and compact range compression for naabu CLI `-p`.
"""

from typing import Dict, List, Sequence, Tuple


MAX_PORTS_BULK_TARGETS = 2000      # Safety limit when scanning > 20 IPs at once
MAX_PORTS_FOCUSED_TARGETS = 65535  # Full TCP audit allowed for <= 20 focused IPs
FOCUSED_TARGET_THRESHOLD = 20


def parse_port_spec(spec: str, max_ports: int = MAX_PORTS_FOCUSED_TARGETS) -> List[int]:
    """
    Parse a port specification string like "22,80,443,8000-8100" into a sorted,
    deduplicated list of valid TCP port integers (1..65535).
    """
    cleaned = (spec or "").strip()
    if not cleaned:
        raise ValueError("กรุณาระบุพอร์ตหรือช่วงพอร์ต เช่น 22,80,443,8000-8100")

    ports = set()
    tokens = [t.strip() for t in cleaned.replace("\n", ",").replace(" ", ",").split(",") if t.strip()]
    if not tokens:
        raise ValueError("รูปแบบพอร์ตไม่ถูกต้อง กรุณาระบุเช่น 22,80,443,8000-8100")

    for tok in tokens:
        if "-" in tok:
            parts = tok.split("-")
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                raise ValueError(f"รูปแบบช่วงพอร์ตไม่ถูกต้อง: '{tok}' (ตัวอย่างที่ถูก: 8000-8100)")
            start_p, end_p = int(parts[0]), int(parts[1])
            if start_p < 1 or end_p > 65535 or start_p > end_p:
                raise ValueError(f"ช่วงพอร์ต '{tok}' ต้องอยู่ในช่วง 1-65535 และค่าเริ่มต้นต้องไม่มากกว่าค่าสิ้นสุด")
            if (len(ports) + (end_p - start_p + 1)) > max_ports:
                raise ValueError(f"จำนวนพอร์ตรวมเกินขีดจำกัด ({max_ports:,} พอร์ต)")
            ports.update(range(start_p, end_p + 1))
        else:
            if not tok.isdigit():
                raise ValueError(f"หมายเลขพอร์ตไม่ถูกต้อง: '{tok}'")
            p = int(tok)
            if p < 1 or p > 65535:
                raise ValueError(f"หมายเลขพอร์ต '{tok}' ต้องอยู่ในช่วง 1-65535")
            ports.add(p)
            if len(ports) > max_ports:
                raise ValueError(f"จำนวนพอร์ตรวมเกินขีดจำกัด ({max_ports:,} พอร์ต)")

    if not ports:
        raise ValueError("ไม่พบหมายเลขพอร์ตที่ใช้งานได้")
    return sorted(ports)


def compress_ports_to_spec(ports: Sequence[int]) -> str:
    """Compress sorted port numbers into compact range notation (e.g. '1-1024,3306,6379')."""
    unique = sorted({int(p) for p in ports if 1 <= int(p) <= 65535})
    if not unique:
        return ""
    ranges: List[str] = []
    start = prev = unique[0]
    for p in unique[1:]:
        if p == prev + 1:
            prev = p
        else:
            ranges.append(f"{start}-{prev}" if start != prev else str(start))
            start = prev = p
    ranges.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(ranges)


WEB_APP_PORTS = sorted({
    80, 443, 3000, 3001, 4443, 5000, 5601, 7001, 8000, 8008, 8080, 8081,
    8088, 8200, 8443, 8500, 8888, 9000, 9001, 9090, 9200, 9443, 10000, 15672,
})

DATABASE_CACHE_PORTS = sorted({
    1433, 1521, 2181, 2379, 3306, 5432, 5672, 5984, 6379, 8086, 8123,
    9000, 9042, 9092, 9200, 9300, 11211, 15672, 27017,
})

REMOTE_INFRA_PORTS = sorted({
    21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 389, 445, 636, 873,
    2049, 2375, 2376, 3389, 5900, 5985, 5986, 6000, 6443, 10250,
})

WELL_KNOWN_1024_PORTS = list(range(1, 1025))


def build_port_profiles(risk_rule_ports: Sequence[int]) -> Dict[str, Dict]:
    """Build catalog of selectable defensive port scan profiles."""
    critical_ports = sorted({int(p) for p in risk_rule_ports if 1 <= int(p) <= 65535})
    extended_ports = sorted(set(WELL_KNOWN_1024_PORTS) | set(critical_ports) | set(WEB_APP_PORTS) | set(DATABASE_CACHE_PORTS))
    return {
        "critical_risk": {
            "id": "critical_risk",
            "label": "High-Risk & Cloud Exposure (แนะนำ)",
            "description": "สแกนพอร์ตเสี่ยงสำคัญทั้งหมด: DB, Remote Access, Container, Admin UI และ Web — เร็วและเหมาะกับทั้ง 10,000+ IPs",
            "ports": critical_ports,
            "ports_count": len(critical_ports),
            "preview": compress_ports_to_spec(critical_ports),
            "speed_hint": "เร็วมาก (เหมาะกับสแกนทุกวัน / 10,000+ IPs)",
        },
        "web_app": {
            "id": "web_app",
            "label": "Web, API & Admin Consoles",
            "description": "โฟกัสพอร์ตเว็บ, API, Staging, Grafana, Kibana, Jenkins, Portainer, Consul, Vault, Webmin",
            "ports": WEB_APP_PORTS,
            "ports_count": len(WEB_APP_PORTS),
            "preview": compress_ports_to_spec(WEB_APP_PORTS),
            "speed_hint": "เร็วมาก",
        },
        "database_cache": {
            "id": "database_cache",
            "label": "Database, Cache & Message Queue",
            "description": "ตรวจจับฐานข้อมูลและ Queue ที่เผลอเปิดออกสาธารณะ (Redis, MongoDB, MySQL, Postgres, MSSQL, Oracle, ES, Kafka, RabbitMQ)",
            "ports": DATABASE_CACHE_PORTS,
            "ports_count": len(DATABASE_CACHE_PORTS),
            "preview": compress_ports_to_spec(DATABASE_CACHE_PORTS),
            "speed_hint": "เร็วมาก",
        },
        "remote_infra": {
            "id": "remote_infra",
            "label": "Remote Access, File Share & Container",
            "description": "ตรวจจับ RDP, SSH, Telnet, SMB, FTP, VNC, WinRM, NFS, LDAP, Docker API, Kubernetes API/Kubelet",
            "ports": REMOTE_INFRA_PORTS,
            "ports_count": len(REMOTE_INFRA_PORTS),
            "preview": compress_ports_to_spec(REMOTE_INFRA_PORTS),
            "speed_hint": "เร็วมาก",
        },
        "well_known_1024": {
            "id": "well_known_1024",
            "label": "Well-Known System Ports (1-1024)",
            "description": "สแกนพอร์ตมาตรฐานระบบทั้งหมด 1-1024 เพื่อตรวจหาบริการเก่าหรือพอร์ตที่ไม่ได้รับอนุญาต",
            "ports": WELL_KNOWN_1024_PORTS,
            "ports_count": len(WELL_KNOWN_1024_PORTS),
            "preview": "1-1024",
            "speed_hint": "ปานกลาง (แนะนำใช้กับ Critical Tier หรือเฉพาะเครื่อง)",
        },
        "top_enterprise": {
            "id": "top_enterprise",
            "label": "Deep Enterprise Audit (1-1024 + High-Risk)",
            "description": "สแกนลึกครบทั้งพอร์ต 1-1024 และพอร์ตฐานข้อมูล/Container/Admin ทั้งหมด (1,060+ พอร์ต)",
            "ports": extended_ports,
            "ports_count": len(extended_ports),
            "preview": f"1-1024 + {len(extended_ports) - 1024} high-risk ports",
            "speed_hint": "ลึก (แนะนำใช้กับ Critical Tier หรือ Audit รายสัปดาห์)",
        },
        "custom": {
            "id": "custom",
            "label": "กำหนดช่วงพอร์ตเอง (Custom Port Range)",
            "description": "ระบุพอร์ตหรือช่วงพอร์ตเองได้ เช่น 22,80,443,8000-8100,9000-9100 (สแกน ≤20 IPs ใส่ได้ถึง 1-65535)",
            "ports": [],
            "ports_count": 0,
            "preview": "เช่น 22,80,443,8000-8100",
            "speed_hint": "ขึ้นอยู่กับจำนวนพอร์ตที่กำหนด",
        },
    }


def resolve_scan_ports(
    port_profile: str,
    custom_ports: str,
    explicit_ports: Sequence[int] | None,
    risk_rule_ports: Sequence[int],
    target_count: int = 1,
) -> Tuple[List[int], str]:
    """
    Resolve final sorted port list and normalized profile label with safety guardrails.
    """
    max_allowed = MAX_PORTS_FOCUSED_TARGETS if target_count <= FOCUSED_TARGET_THRESHOLD else MAX_PORTS_BULK_TARGETS

    if explicit_ports:
        cleaned = sorted({int(p) for p in explicit_ports if 1 <= int(p) <= 65535})
        if not cleaned:
            raise ValueError("รายการพอร์ตที่ระบุไม่ถูกต้อง")
        if len(cleaned) > max_allowed:
            raise ValueError(
                f"สแกน {target_count:,} IPs พร้อมกัน จำกัดสูงสุด {max_allowed:,} พอร์ตต่อรอบ (ลดจำนวนพอร์ตหรือเลือก Critical Tier)"
            )
        return cleaned, port_profile or "custom"

    profiles = build_port_profiles(risk_rule_ports)
    prof_key = (port_profile or "critical_risk").strip().lower()
    if prof_key not in profiles:
        raise ValueError(f"ไม่พบโปรไฟล์พอร์ต '{port_profile}'")

    if prof_key == "custom":
        parsed = parse_port_spec(custom_ports, max_ports=max_allowed)
        return parsed, "custom"

    ports = list(profiles[prof_key]["ports"])
    if len(ports) > max_allowed:
        raise ValueError(
            f"โปรไฟล์ '{prof_key}' มี {len(ports):,} พอร์ต เกินขีดจำกัด {max_allowed:,} พอร์ตสำหรับการสแกน {target_count:,} IPs พร้อมกัน"
        )
    return ports, prof_key
