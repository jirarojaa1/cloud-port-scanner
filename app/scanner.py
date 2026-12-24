from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import resource
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, Iterable, List, Optional, Sequence, Tuple

from .models import PortScanResult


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


def detect_scanner_capabilities() -> dict:
    """Inspect host OS limits and available high-speed discovery engines."""
    naabu_path = shutil.which("naabu") or ("/usr/local/bin/naabu" if Path("/usr/local/bin/naabu").exists() else None)
    try:
        soft_nofile, hard_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
    except Exception:
        soft_nofile, hard_nofile = 1024, 1024
    return {
        "preferred_engine": "naabu_2stage" if naabu_path else "async_chunked_pool",
        "naabu_installed": bool(naabu_path),
        "naabu_path": naabu_path,
        "cpu_count": os.cpu_count() or 1,
        "nofile_soft": soft_nofile,
        "nofile_hard": hard_nofile,
        "recommended_max_concurrency": min(500, max(50, soft_nofile // 4)),
    }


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
    grab_banner: bool = True,
) -> PortScanResult:
    start = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port),
            timeout=timeout_sec,
        )
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        banner = ""
        if grab_banner:
            try:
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


from .port_profiles import compress_ports_to_spec


async def _run_naabu_chunk(
    naabu_bin: str,
    ips: Sequence[str],
    ports: Sequence[int],
    rate_pps: int,
    concurrency: int,
    timeout_sec: float,
) -> List[Tuple[str, int]]:
    """Run Stage-1 ultra-fast port discovery via ProjectDiscovery naabu on a chunk of IPs."""
    port_arg = compress_ports_to_spec(ports)
    timeout_ms = max(500, int(timeout_sec * 1000))
    rate = max(100, min(int(rate_pps), 20000))
    conc = max(10, min(int(concurrency), 1000))

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fh:
        for ip in ips:
            fh.write(ip + "\n")
        list_path = fh.name

    try:
        cmd = [
            naabu_bin,
            "-l", list_path,
            "-p", port_arg,
            "-rate", str(rate),
            "-c", str(conc),
            "-timeout", str(timeout_ms),
            "-retries", "1",
            "-silent",
            "-json",
            "-no-stdin",
        ]
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _stderr = await proc.communicate()
        found: List[Tuple[str, int]] = []
        seen = set()
        for line in stdout.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                ip = str(obj.get("ip") or obj.get("host") or "").strip()
                port = int(obj.get("port"))
                if ip and (ip, port) not in seen:
                    seen.add((ip, port))
                    found.append((ip, port))
            except Exception:
                continue
        return found
    finally:
        try:
            os.unlink(list_path)
        except OSError:
            pass


async def _verify_open_pairs_with_banners(
    pairs: Sequence[Tuple[str, int]],
    concurrency: int = 100,
    timeout_sec: float = 1.5,
) -> List[PortScanResult]:
    """Stage-2 banner grabbing ONLY for ports confirmed open in Stage 1."""
    if not pairs:
        return []
    worker_count = max(1, min(concurrency, len(pairs), 200))
    queue: asyncio.Queue = asyncio.Queue(maxsize=worker_count * 2)
    open_results: List[PortScanResult] = []

    async def worker() -> None:
        while True:
            item = await queue.get()
            if item is None:
                queue.task_done()
                break
            ip, port = item
            res = await _probe_single_port(ip, port, timeout_sec=timeout_sec, grab_banner=True)
            if res.is_open:
                open_results.append(res)
            queue.task_done()

    workers = [asyncio.create_task(worker()) for _ in range(worker_count)]
    for pair in pairs:
        await queue.put(pair)
    for _ in workers:
        await queue.put(None)
    await asyncio.gather(*workers)
    return open_results


async def _scan_bounded_worker_pool(
    ips: Sequence[str],
    ports: Sequence[int],
    concurrency: int,
    timeout_sec: float,
    on_progress: Optional[Callable[[int, int, int, str], None]] = None,
    cancel_event: Optional[asyncio.Event] = None,
) -> List[PortScanResult]:
    """
    Constant-memory O(concurrency) bounded async worker pool for TCP connect + banner scan.
    Safe for 10,000+ IPs without allocating hundreds of thousands of coroutine objects at once.
    """
    worker_count = max(1, min(concurrency, 500))
    queue: asyncio.Queue = asyncio.Queue(maxsize=worker_count * 2)
    open_results: List[PortScanResult] = []
    total_ips = len(ips)
    completed_probes = 0
    ports_per_ip = max(1, len(ports))

    async def worker() -> None:
        nonlocal completed_probes
        while True:
            item = await queue.get()
            if item is None:
                queue.task_done()
                break
            if cancel_event and cancel_event.is_set():
                queue.task_done()
                continue
            ip, port = item
            res = await _probe_single_port(ip, port, timeout_sec=timeout_sec, grab_banner=True)
            if res.is_open:
                open_results.append(res)
            completed_probes += 1
            if on_progress and (completed_probes % (ports_per_ip * 5) == 0):
                approx_ips = min(total_ips, completed_probes // ports_per_ip)
                on_progress(approx_ips, total_ips, len(open_results), "DISCOVERY_AND_BANNER")
            queue.task_done()

    workers = [asyncio.create_task(worker()) for _ in range(worker_count)]
    for ip in ips:
        if cancel_event and cancel_event.is_set():
            break
        for port in ports:
            if cancel_event and cancel_event.is_set():
                break
            await queue.put((ip, int(port)))

    for _ in workers:
        await queue.put(None)
    await asyncio.gather(*workers)

    if on_progress:
        on_progress(total_ips, total_ips, len(open_results), "COMPLETED")
    return open_results


async def scan_targets_async(
    ips: Sequence[str],
    ports: Sequence[int],
    concurrency: int = 100,
    timeout_sec: float = 1.5,
    allowed_cidrs: Optional[Sequence[str]] = None,
    allow_loopback: bool = False,
    rate_pps: int = 1500,
    chunk_size: int = 1000,
    prefer_naabu: bool = True,
    on_progress: Optional[Callable[[int, int, int, str], None]] = None,
    cancel_event: Optional[asyncio.Event] = None,
) -> List[PortScanResult]:
    """
    High-Scale 2-Stage Scanner:
    - Uses `naabu` (Stage 1 SYN/Connect fast discovery in chunks) + targeted Python Stage 2 banner grabbing
      when `naabu` is installed and scanning non-loopback targets (>= 20 IPs or prefer_naabu).
    - Falls back cleanly to a constant-memory bounded async worker pool when `naabu` is unavailable.
    """
    valid_ips = validate_targets(ips, allowed_cidrs=allowed_cidrs, allow_loopback=allow_loopback)
    if not valid_ips or not ports:
        return []

    caps = detect_scanner_capabilities()
    naabu_bin = caps["naabu_path"]
    has_loopback = any(ipaddress.ip_address(ip).is_loopback for ip in valid_ips)

    if prefer_naabu and naabu_bin and not has_loopback and len(valid_ips) >= 10:
        discovered_pairs: List[Tuple[str, int]] = []
        total_ips = len(valid_ips)
        step = max(50, min(chunk_size, 5000))
        processed = 0

        for idx in range(0, total_ips, step):
            if cancel_event and cancel_event.is_set():
                break
            chunk = valid_ips[idx : idx + step]
            chunk_pairs = await _run_naabu_chunk(
                naabu_bin=naabu_bin,
                ips=chunk,
                ports=ports,
                rate_pps=rate_pps,
                concurrency=concurrency,
                timeout_sec=timeout_sec,
            )
            discovered_pairs.extend(chunk_pairs)
            processed = min(total_ips, idx + len(chunk))
            if on_progress:
                on_progress(processed, total_ips, len(discovered_pairs), "STAGE1_NAABU_DISCOVERY")

        if cancel_event and cancel_event.is_set():
            return []

        if on_progress:
            on_progress(total_ips, total_ips, len(discovered_pairs), "STAGE2_BANNER_VERIFICATION")

        return await _verify_open_pairs_with_banners(
            discovered_pairs,
            concurrency=min(concurrency, 150),
            timeout_sec=timeout_sec,
        )

    return await _scan_bounded_worker_pool(
        ips=valid_ips,
        ports=ports,
        concurrency=concurrency,
        timeout_sec=timeout_sec,
        on_progress=on_progress,
        cancel_event=cancel_event,
    )
