from __future__ import annotations

import asyncio
import ipaddress
import socket
import time
from typing import Iterable, List, Optional, Sequence

from .models import PortScanResult


# Lightweight, safe banner probes (non-destructive read/hello only)
SERVICE_HINTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    2375: "Docker API",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    6443: "Kubernetes API",
    8080: "HTTP-Alt",
    9090: "Prometheus/Admin",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


class ScopeGuardError(ValueError):
    """Raised when a target is outside permitted scanning boundaries."""


def validate_targets(
    targets: Iterable[str],
    allowed_cidrs: Optional[Sequence[str]] = None,
    allow_loopback: bool = False,
) -> List[str]:
    """Validate target IPs and enforce scope allowlists before active scanning."""
    allowed_nets = [ipaddress.ip_network(c, strict=False) for c in (allowed_cidrs or [])]
    validated: List[str] = []

    for raw in targets:
        raw = raw.strip()
        if not raw:
            continue
        try:
            ip_obj = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise ScopeGuardError(f"Invalid IP address: {raw}") from exc

        if ip_obj.is_multicast or ip_obj.is_unspecified:
            raise ScopeGuardError(f"Unsupported non-unicast target IP: {raw}")
        if ip_obj.is_loopback and not allow_loopback:
            raise ScopeGuardError(f"Loopback target blocked by scope guard: {raw}")

        if allowed_nets and not any(ip_obj in net for net in allowed_nets):
            raise ScopeGuardError(f"Target {raw} is outside allowed_cidrs scope")

        validated.append(str(ip_obj))

    return validated


def _infer_service_from_banner(port: int, banner: str) -> str:
    low = banner.lower()
    if low.startswith("ssh-"):
        return "SSH"
    if "mysql" in low or "mariadb" in low:
        return "MySQL / MariaDB"
    if "redis" in low or "+pong" in low or "-noauth" in low:
        return "Redis"
    if "http/" in low:
        return "HTTPS" if port == 443 else "HTTP"
    if "rfb " in low:
        return "VNC"
    if "220 " in low and "ftp" in low:
        return "FTP"
    return SERVICE_HINTS.get(port, f"tcp/{port}")


async def _probe_single_port(
    ip: str,
    port: int,
    timeout_sec: float,
    semaphore: asyncio.Semaphore,
) -> PortScanResult:
    async with semaphore:
        start = time.perf_counter()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=timeout_sec,
            )
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            banner = ""
            try:
                # Minimal read-only protocol probes for HTTP-like and Redis ports
                if port in (80, 8080, 9090, 9200):
                    writer.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii"))
                    await writer.drain()
                elif port == 6379:
                    writer.write(b"PING\r\n")
                    await writer.drain()
                data = await asyncio.wait_for(reader.read(256), timeout=min(0.6, timeout_sec))
                banner = data.decode("utf-8", errors="replace").strip().replace("\r\n", " | ").replace("\n", " | ")[:160]
            except Exception:
                banner = ""
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

            detected = _infer_service_from_banner(port, banner)
            return PortScanResult(
                ip=ip,
                port=port,
                is_open=True,
                latency_ms=latency_ms,
                banner=banner,
                detected_service=detected,
            )
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            latency_ms = round((time.perf_counter() - start) * 1000, 2)
            return PortScanResult(ip=ip, port=port, is_open=False, latency_ms=latency_ms)


async def scan_targets_async(
    ips: Sequence[str],
    ports: Sequence[int],
    concurrency: int = 50,
    timeout_sec: float = 1.5,
    allowed_cidrs: Optional[Sequence[str]] = None,
    allow_loopback: bool = False,
) -> List[PortScanResult]:
    """Perform rate-limited asynchronous TCP connect + banner scan."""
    valid_ips = validate_targets(ips, allowed_cidrs=allowed_cidrs, allow_loopback=allow_loopback)
    bounded_concurrency = max(1, min(concurrency, 200))
    semaphore = asyncio.Semaphore(bounded_concurrency)

    tasks = [
        _probe_single_port(ip, int(port), timeout_sec=timeout_sec, semaphore=semaphore)
        for ip in valid_ips
        for port in ports
    ]
    results = await asyncio.gather(*tasks)
    return [r for r in results if r.is_open]
