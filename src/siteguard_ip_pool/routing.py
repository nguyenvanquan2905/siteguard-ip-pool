"""Routing Layer — send a session's browser traffic out through its leased IP.

Every inventory IP carries a ``proxy_url``: the local endpoint of the routing tool that
egresses through that IP — a 3proxy / mubeng listener (``http://127.0.0.1:8101``), a SOCKS
gateway in front of a WireGuard tunnel (``socks5://127.0.0.1:1081``)… Credentials stay in
the routing tool: Chromium's ``--proxy-server`` takes no user/password.

browser-use 1.0 has no proxy option for a local Chromium, so :class:`ChromiumProxyRouter`
starts Chromium itself with ``--proxy-server`` and hands browser-use a ``cdp_url``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import shutil
import subprocess
import tempfile
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from siteguard_ip_pool.models import Lease
from siteguard_ip_pool.monitor import NetworkMonitor

_logger = logging.getLogger("siteguard_ip_pool")


@dataclass
class RouteHandle:
    lease: Lease
    browser_options: dict[str, Any] = field(default_factory=dict)  # merged into Browser(...)
    _close: Callable[[], Awaitable[None]] | None = None
    monitor: NetworkMonitor | None = None  # per-request Ban Detection, when available
    blocked: asyncio.Event = field(default_factory=asyncio.Event)  # hard block seen live

    async def close(self) -> None:
        if self.monitor is not None:
            await self.monitor.stop()
        if self._close is not None:
            close, self._close = self._close, None
            await close()


class Router(Protocol):
    async def open(self, lease: Lease, *, watch_hosts: Iterable[str] = ()) -> RouteHandle: ...


class StaticRouter:
    """No browser launch: only passes the proxy along (cloud browser / tests)."""

    async def open(self, lease: Lease, *, watch_hosts: Iterable[str] = ()) -> RouteHandle:
        return RouteHandle(lease, {"proxy_url": lease.proxy_url})


_CHROME_CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
)


# Keep every packet on the leased IP. Chrome's own background services (updates, component
# downloads, sync) would otherwise spend the IP's reputation with Google.
_EGRESS_ONLY_ARGS = (
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
)
# WebRTC would send UDP (STUN) straight out of the machine and show the site its real
# address. The --force-webrtc-ip-handling-policy switch is ignored by current Chrome
# (measured on 158); the profile preference is honoured.
_EGRESS_ONLY_PREFS = {"webrtc": {"ip_handling_policy": "disable_non_proxied_udp"}}


def find_chromium(explicit: str | None = None) -> str | None:
    if explicit:
        return explicit
    for name in ("chromium", "chrome", "google-chrome"):
        found = shutil.which(name)
        if found:
            return found
    return next((p for p in _CHROME_CANDIDATES if Path(p).is_file()), None)


class ChromiumProxyRouter:
    """Launch one Chromium per session behind its IP; browser-use attaches over CDP."""

    def __init__(
        self,
        executable_path: str | None = None,
        *,
        headless: bool | None = None,
        startup_timeout_seconds: float = 20.0,
        extra_args: tuple[str, ...] = (),
        monitor: bool = True,
    ) -> None:
        self.executable_path = executable_path
        self.headless = headless
        self.startup_timeout_seconds = startup_timeout_seconds
        self.extra_args = extra_args
        self.monitor = monitor

    async def open(self, lease: Lease, *, watch_hosts: Iterable[str] = ()) -> RouteHandle:
        exe = find_chromium(self.executable_path)
        if exe is None:
            raise RuntimeError("Chromium not found: set BC_IP_CHROMIUM_PATH")
        profile = Path(tempfile.mkdtemp(prefix="bc-ip-"))
        (profile / "Default").mkdir()
        (profile / "Default" / "Preferences").write_text(
            json.dumps(_EGRESS_ONLY_PREFS), encoding="utf-8"
        )
        args = [
            exe,
            f"--proxy-server={lease.proxy_url}",
            "--proxy-bypass-list=<-loopback>",
            "--remote-debugging-port=0",
            "--remote-debugging-address=127.0.0.1",
            f"--user-data-dir={profile}",
            "--no-first-run",
            "--no-default-browser-check",
            *_EGRESS_ONLY_ARGS,
            *self.extra_args,
        ]
        if self.headless:
            args.append("--headless=new")
        args.append("about:blank")
        proc = subprocess.Popen(  # noqa: S603 — fixed argv, no shell
            args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        try:
            port = await self._wait_port(profile / "DevToolsActivePort", proc)
        except Exception:
            _kill(proc, profile)
            raise
        _logger.info("egress route opened", extra={"ip_id": lease.ip_id, "cdp_port": port})

        async def close() -> None:
            await asyncio.to_thread(_kill, proc, profile)

        cdp_url = f"http://127.0.0.1:{port}"
        handle = RouteHandle(lease, {"cdp_url": cdp_url}, close)
        hosts = tuple(watch_hosts)
        if self.monitor and hosts:
            monitor = NetworkMonitor(cdp_url, watch_hosts=hosts)
            try:
                await monitor.start()
                handle.monitor = monitor
            except Exception:  # noqa: BLE001 — run unmonitored rather than not at all
                _logger.warning("cdp monitor unavailable", exc_info=True)
                await monitor.stop()
        return handle

    async def _wait_port(self, marker: Path, proc: subprocess.Popen[bytes]) -> int:
        deadline = asyncio.get_running_loop().time() + self.startup_timeout_seconds
        while asyncio.get_running_loop().time() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"Chromium exited early (code {proc.returncode})")
            if marker.is_file():
                try:
                    first = marker.read_text(encoding="utf-8").splitlines()[:1]
                except PermissionError:  # Windows: Chrome still has the file open to write it
                    first = []
                if first and first[0].strip().isdigit():
                    return int(first[0])
            await asyncio.sleep(0.1)
        raise TimeoutError("Chromium did not open its DevTools port in time")


def _kill(proc: subprocess.Popen[bytes], profile: Path) -> None:
    with contextlib.suppress(Exception):
        proc.terminate()
        proc.wait(timeout=5)
    if proc.poll() is None:
        with contextlib.suppress(Exception):
            proc.kill()
    shutil.rmtree(profile, ignore_errors=True)
