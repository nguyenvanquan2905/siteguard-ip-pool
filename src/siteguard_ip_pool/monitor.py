"""Per-request Ban Detection over CDP.

Attaches a *second* CDP client to the Chromium the Routing Layer launched (browser-use keeps
its own) and watches every page / out-of-process iframe's network responses. Only the
booking site's own hosts count, and only unambiguous evidence:

* top-level documents: 2xx/3xx → GOOD, 403 → BLOCK, 429 → RATE_LIMIT (an iframe's
  document is not the site answering the session — a denied widget frame is no ban)
* a 403 HTML document that turns out to be a CAPTCHA page → SUSPICIOUS (bot managers serve
  challenges with 403); otherwise, or if its content is unavailable, it stays a BLOCK
* a 2xx HTML document is GOOD only after its content was checked (:func:`classify_page`):
  block and CAPTCHA pages are often served with HTTP 200
* XHR / fetch to the site: 429 → RATE_LIMIT (an API 403 is usually auth, not a ban)
* ``cf-mitigated: challenge`` (Cloudflare challenge page) → SUSPICIOUS

An embedded reCAPTCHA widget is *not* a signal (many booking forms carry one); a CAPTCHA the
agent actually hits still comes back as the attempt's ``CHALLENGE``.
Signals are reported as they happen, so a block is in the score before the run ends.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import itertools
import json
import logging
from collections import Counter
from collections.abc import Awaitable, Callable, Iterable
from typing import Any
from urllib.parse import urlsplit

from siteguard_ip_pool.models import Signal
from siteguard_ip_pool.pages import classify_page

_logger = logging.getLogger("siteguard_ip_pool")
OnSignal = Callable[[Signal, str], Awaitable[None]]
_ATTACH_TYPES = ("page", "iframe")
_MAX_BODY = 512 * 1024  # bytes on the wire; block pages are small, do not fetch more
_HTML_TYPES = ("text/html", "application/xhtml+xml")


def host_matches(host: str, patterns: Iterable[str]) -> bool:
    host = host.lower()
    for pattern in patterns:
        base = pattern.lower().lstrip("*.").strip()
        if base and (host == base or host.endswith("." + base)):
            return True
    return False


def classify_response(
    url: str,
    status: int,
    resource_type: str,
    headers: dict[str, Any],
    watch_hosts: Iterable[str],
    *,
    top_level: bool = True,
) -> Signal | None:
    """Signal of one network response, or None when it says nothing about the IP.

    ``top_level`` is False for a document loaded into an iframe.
    """
    host = urlsplit(url).hostname or ""
    if not host_matches(host, watch_hosts):
        return None
    lowered = {str(k).lower(): str(v).lower() for k, v in headers.items()}
    if "challenge" in lowered.get("cf-mitigated", ""):
        return Signal.SUSPICIOUS
    if resource_type == "Document":
        if not top_level:
            return None
        if status == 429:
            return Signal.RATE_LIMIT
        if status == 403:
            return Signal.BLOCK
        if 200 <= status < 400:
            return Signal.GOOD
        return None
    if resource_type in ("XHR", "Fetch") and status == 429:
        return Signal.RATE_LIMIT
    return None


class NetworkMonitor:
    def __init__(
        self,
        cdp_url: str,
        *,
        watch_hosts: Iterable[str],
        on_signal: OnSignal | None = None,
    ) -> None:
        self.cdp_url = cdp_url.rstrip("/")
        self.watch_hosts = tuple(watch_hosts)
        self.on_signal = on_signal
        self.counts: Counter[Signal] = Counter()
        self._ws: Any = None
        self._ids = itertools.count(1)
        self._task: asyncio.Task[None] | None = None
        self._attached: set[str] = set()
        self._targets: dict[str, tuple[str, str]] = {}  # CDP session -> (target id, type)
        # documents whose content still has to be judged
        # (session, request) -> (url, signal by status alone)
        self._loading: dict[tuple[str | None, str], tuple[str, Signal]] = {}
        # id of our getResponseBody call -> the same
        self._bodies: dict[int, tuple[str, Signal]] = {}

    async def start(self) -> None:
        import websockets

        version = await asyncio.to_thread(_get_json, f"{self.cdp_url}/json/version")
        self._ws = await websockets.connect(
            version["webSocketDebuggerUrl"], max_size=16 * 1024 * 1024
        )
        self._task = asyncio.create_task(self._read(), name="ip-pool-monitor")
        await self._send("Target.setDiscoverTargets", discover=True)

    async def stop(self) -> None:
        for _ in range(10):  # let a last requested body come in (max 0.5 s)
            if not self._bodies or self._task is None or self._task.done():
                break
            await asyncio.sleep(0.05)
        if self._task is not None:
            self._task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._task
        # a 403 whose content never came is still a 403
        pending = [*self._loading.values(), *self._bodies.values()]
        self._loading.clear()
        self._bodies.clear()
        for url, by_status in pending:
            if by_status == Signal.BLOCK:
                await self.emit(by_status, url)
        if self._ws is not None:
            with contextlib.suppress(Exception):
                await self._ws.close()

    async def _send(
        self, method: str, session_id: str | None = None, *, msg_id: int | None = None,
        **params: Any,
    ) -> None:
        msg: dict[str, Any] = {
            "id": next(self._ids) if msg_id is None else msg_id,
            "method": method,
            "params": params,
        }
        if session_id:
            msg["sessionId"] = session_id
        await self._ws.send(json.dumps(msg))

    async def _read(self) -> None:
        try:
            async for raw in self._ws:
                await self._handle(json.loads(raw))
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 — browser gone: monitoring just ends
            _logger.debug("cdp monitor stopped", exc_info=True)

    async def _handle(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        params = msg.get("params") or {}
        if msg.get("id") in self._bodies:
            await self._judge_body(*self._bodies.pop(msg["id"]), msg.get("result"))
            return
        if method == "Target.targetCreated":
            info = params.get("targetInfo") or {}
            tid = info.get("targetId")
            if info.get("type") in _ATTACH_TYPES and tid and tid not in self._attached:
                self._attached.add(tid)
                await self._send("Target.attachToTarget", targetId=tid, flatten=True)
        elif method == "Target.attachedToTarget":
            sid = params.get("sessionId")
            info = params.get("targetInfo") or {}
            if sid and info.get("targetId"):
                self._targets[sid] = (str(info["targetId"]), str(info.get("type", "")))
            if sid:
                await self._send("Network.enable", session_id=sid)
                await self._send("Runtime.runIfWaitingForDebugger", session_id=sid)
        elif method == "Network.responseReceived":
            resp = params.get("response") or {}
            signal = classify_response(
                str(resp.get("url", "")),
                int(resp.get("status") or 0),
                str(params.get("type", "")),
                resp.get("headers") or {},
                self.watch_hosts,
                top_level=self._top_level(msg.get("sessionId"), params.get("frameId")),
            )
            if signal is None:
                return
            url, request_id = str(resp.get("url", "")), params.get("requestId")
            mime = str(resp.get("mimeType", "")).lower()
            judged = signal in (Signal.GOOD, Signal.BLOCK)
            if judged and request_id and mime in _HTML_TYPES:
                self._loading[(msg.get("sessionId"), request_id)] = (url, signal)
            else:
                await self.emit(signal, url)
        elif method in ("Network.loadingFinished", "Network.loadingFailed"):
            sid, request_id = msg.get("sessionId"), str(params.get("requestId"))
            pending = self._loading.pop((sid, request_id), None)
            if pending is None:
                return
            url, by_status = pending
            if method == "Network.loadingFailed":
                if by_status == Signal.BLOCK:
                    await self.emit(by_status, url)
                return
            if (params.get("encodedDataLength") or 0) > _MAX_BODY:
                await self.emit(by_status, url)
                return
            call = next(self._ids)
            self._bodies[call] = pending
            # answered through _read(): never wait for a reply inside the read loop
            await self._send(
                "Network.getResponseBody", session_id=sid, msg_id=call, requestId=request_id
            )

    async def _judge_body(
        self, url: str, by_status: Signal, result: dict[str, Any] | None
    ) -> None:
        if result is None:  # body already dropped by the browser: a 200 then says nothing
            if by_status == Signal.BLOCK:
                await self.emit(by_status, url)
            return
        body = str(result.get("body", ""))
        if result.get("base64Encoded"):
            try:
                body = base64.b64decode(body).decode("utf-8", "replace")
            except (ValueError, binascii.Error):
                if by_status != Signal.BLOCK:
                    return
                body = ""
        found = classify_page(body)
        if by_status == Signal.BLOCK and found != Signal.SUSPICIOUS:
            found = Signal.BLOCK
        await self.emit(found or by_status, url)

    def _top_level(self, session_id: str | None, frame_id: str | None) -> bool:
        """A page target's main frame has the target's id; anything else is an iframe."""
        target = self._targets.get(session_id or "")
        if target is None:
            return True  # unknown session: judge by resource type alone
        target_id, kind = target
        return kind == "page" and (frame_id is None or frame_id == target_id)

    async def emit(self, signal: Signal, url: str) -> None:
        self.counts[signal] += 1
        if self.on_signal is not None:
            try:
                await self.on_signal(signal, url)
            except Exception:  # noqa: BLE001 — scoring must never break the run
                _logger.exception("cdp monitor signal handler failed")


def _get_json(url: str) -> Any:
    """Plain local GET: no proxy from the environment, no TLS setup (http://127.0.0.1)."""
    import urllib.request

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as resp:  # noqa: S310 — fixed local CDP endpoint
        return json.loads(resp.read().decode("utf-8"))
