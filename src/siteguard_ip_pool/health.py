"""Proxy health check — find dead egress IPs before a booking does.

Every ``interval`` seconds each usable IP fetches one small echo URL *through its own proxy*.
* Fails → ``PROXY_ERROR`` on the IP's overall score (a dead proxy sinks to quarantine
  after a few rounds; it comes back by itself once the check passes and it has rested).
* Passes → the exit address is recorded; two IPs exiting through the same address are
  reported (a mis-configured routing tool — they would share one reputation on every site).

Checks hit a neutral echo service, never a booking site.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

from siteguard_ip_pool.models import IpRecord, Pool, Signal
from siteguard_ip_pool.sessions import SessionManager

_logger = logging.getLogger("siteguard_ip_pool")


@dataclass(frozen=True, slots=True)
class ExitInfo:
    """What a neutral echo service sees of one egress."""

    address: str
    country: str | None = None  # ISO-3166 alpha-2
    org: str | None = None  # "AS7552 Viettel Group"


# (proxy_url, check_url, timeout) -> exit (a bare address is fine); raises on failure
Probe = Callable[[str, str, float], Awaitable[ExitInfo | str]]


_SSL: Any = None


def _ssl_context() -> Any:
    """One shared TLS context: building it (CA bundle load) costs ~0.3 s per client."""
    global _SSL
    if _SSL is None:
        import ssl

        import certifi

        _SSL = ssl.create_default_context(cafile=certifi.where())
    return _SSL


async def httpx_probe(proxy_url: str, url: str, timeout: float) -> ExitInfo:
    import httpx

    async with httpx.AsyncClient(
        proxy=proxy_url, timeout=timeout, verify=_ssl_context(), trust_env=False
    ) as client:
        resp = await client.get(url)
        resp.raise_for_status()
        try:
            data: Any = resp.json()
        except ValueError:
            data = resp.text.strip()
        return parse_exit(data)


def parse_exit(data: Any) -> ExitInfo:
    """ipinfo.io / ifconfig.co / ipify / httpbin JSON or plain text; not an address → error."""
    if not isinstance(data, dict):
        data = {"ip": data}
    address = str(ipaddress.ip_address(str(data.get("ip") or data.get("origin") or "").strip()))
    country = str(data.get("country_iso") or data.get("country") or "").strip().upper()
    org = " ".join(str(data.get(k) or "") for k in ("asn", "asn_org") if data.get("asn_org"))
    org = str(data.get("org") or org).strip()
    return ExitInfo(address, country if len(country) == 2 else None, org or None)


@dataclass(slots=True)
class HealthReport:
    checked: int = 0
    ok: list[str] = field(default_factory=list)
    failed: dict[str, str] = field(default_factory=dict)  # ip_id -> error
    mismatch: dict[str, list[str]] = field(default_factory=dict)  # ip_id -> wrong facts
    shared_exit: dict[str, list[str]] = field(default_factory=dict)  # address -> ip_ids


class ProxyHealthChecker:
    def __init__(
        self,
        sessions: SessionManager,
        *,
        url: str = "https://ipinfo.io/json",
        timeout: float = 10.0,
        concurrency: int = 20,
        probe: Probe = httpx_probe,
    ) -> None:
        self.sessions = sessions
        self.inventory = sessions.inventory
        self.url = url
        self.timeout = timeout
        self.concurrency = concurrency
        self.probe = probe
        self._task: asyncio.Task[None] | None = None

    async def run_once(self) -> HealthReport:
        await self.inventory.reload()
        targets = [ip for ip in self.inventory.all() if ip.status != Pool.DISABLED]
        gate = asyncio.Semaphore(self.concurrency)

        async def check(ip: IpRecord) -> tuple[str, ExitInfo | None, str | None]:
            async with gate:  # network I/O outside the inventory lock
                try:
                    seen = await self.probe(ip.proxy_url, self.url, self.timeout)
                    return ip.ip_id, ExitInfo(seen) if isinstance(seen, str) else seen, None
                except Exception as exc:  # noqa: BLE001 — any failure = unhealthy proxy
                    return ip.ip_id, None, f"{type(exc).__name__}: {exc}"[:200]

        results = await asyncio.gather(*(check(ip) for ip in targets))
        report = HealthReport(checked=len(results))
        async with self.inventory.transaction():
            now = self.inventory.clock.utc_now().isoformat()
            for ip_id, seen, error in results:
                ip = self.inventory.get(ip_id)
                if ip is None:
                    continue
                if seen is not None:
                    if seen.address != ip.address:  # another exit: old facts no longer hold
                        ip.exit_country = ip.exit_org = None
                    ip.address, ip.health_ok_at, ip.health_failures = seen.address, now, 0
                    ip.exit_country = seen.country or ip.exit_country
                    ip.exit_org = seen.org or ip.exit_org
                    if wrong := ip.mismatch():
                        report.mismatch[ip_id] = wrong
                    report.ok.append(ip_id)
                else:
                    ip.health_failures += 1
                    self.sessions.reputation.apply(ip_id, Signal.PROXY_ERROR)
                    report.failed[ip_id] = error or "unknown"
            by_exit: dict[str, list[str]] = defaultdict(list)
            for ip in self.inventory.all():
                if ip.address and ip.status != Pool.DISABLED:
                    by_exit[ip.address].append(ip.ip_id)
        report.shared_exit = {a: ids for a, ids in by_exit.items() if len(ids) > 1}
        if report.failed or report.shared_exit or report.mismatch:
            _logger.warning(
                "proxy health issues",
                extra={
                    "failed": sorted(report.failed),
                    "mismatch": report.mismatch,
                    "shared_exit_count": len(report.shared_exit),
                },
            )
        _logger.info(
            "proxy health checked",
            extra={"checked": report.checked, "ok": len(report.ok), "failed": len(report.failed)},
        )
        return report

    def start(self, interval_seconds: float) -> asyncio.Task[None]:
        async def loop() -> None:
            while True:
                try:
                    await self.run_once()
                except Exception:  # noqa: BLE001 — the loop must survive one bad round
                    _logger.exception("proxy health round failed")
                await asyncio.sleep(interval_seconds)

        self._task = asyncio.create_task(loop(), name="ip-pool-health")
        return self._task

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._task
            self._task = None
