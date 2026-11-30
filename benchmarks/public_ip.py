"""Real Chrome through the IP pool against well-known public IP-check services."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
import httpx  # noqa: E402
from cdp import HITS, WEBRTC_JS, Page, make_handler

from siteguard_ip_pool import (  # noqa: E402
    ChromiumProxyRouter,
    Criteria,
    IpInventory,
    IpRecord,
    SessionManager,
)

logging.disable(logging.CRITICAL)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b", re.I)
SITES = [
    ("ipify", "https://api.ipify.org/?format=json", "api.ipify.org"),
    ("ipinfo", "https://ipinfo.io/json", "ipinfo.io"),
    ("cloudflare", "https://www.cloudflare.com/cdn-cgi/trace", "www.cloudflare.com"),
    ("httpbin", "https://httpbin.org/ip", "httpbin.org"),
    ("icanhazip", "https://ipv4.icanhazip.com/", "ipv4.icanhazip.com"),
    ("ifconfig.me", "https://ifconfig.me/ip", "ifconfig.me"),
]


def first_ip(text: str, name: str) -> str | None:
    if name == "cloudflare":
        m = re.search(r"^ip=(\S+)", text, re.M)
        return m.group(1) if m else None
    m = IP_RE.search(text)
    return m.group(0) if m else None


async def run(label: str, extra_args: tuple[str, ...], port: int, direct: str) -> dict:
    server = await asyncio.start_server(make_handler(port), "127.0.0.1", port)
    HITS[port].clear()
    sm = SessionManager(
        IpInventory(
            [IpRecord("IP01", f"http://127.0.0.1:{port}", country="VN", asn="Viettel", score=98)]
        )
    )
    lease = await sm.acquire("S", Criteria(country="VN"), site="ipcheck")
    signals: list[tuple[str, str]] = []
    router = ChromiumProxyRouter(headless=True, extra_args=extra_args)
    handle = await router.open(lease, watch_hosts=tuple(h for _, _, h in SITES))

    async def on_signal(sig, url):
        signals.append((str(sig), url.split("/")[2]))
        await sm.report_ip(lease.ip_id, sig, site="ipcheck")

    handle.monitor.on_signal = on_signal
    page = await Page.attach(handle.browser_options["cdp_url"])
    rows = []
    for name, url, host in SITES:
        t = time.perf_counter()
        status, html = await page.goto(url)
        rows.append(
            {
                "site": name,
                "http": status,
                "same_ip_as_machine": first_ip(html or "", name) == direct,
                "load_ms": round((time.perf_counter() - t) * 1000),
                "via_proxy": host in HITS[port],
            }
        )
    res = await page.call(
        "Runtime.evaluate", expression=WEBRTC_JS, awaitPromise=True, returnByValue=True
    )
    cands = json.loads(res["result"].get("value") or "[]")
    await page.ws.close()
    await handle.close()
    server.close()
    srflx = [c for c in cands if c["type"] == "srflx"]
    return {
        "variant": label,
        "pages": rows,
        "monitor_signals": signals,
        "webrtc_candidates": [(c["type"], c["protocol"]) for c in cands],
        "webrtc_udp_leak": bool(srflx),
        "proxy_connect_hosts": sorted(set(HITS[port])),
        "score_after": sm.inventory.get("IP01").effective("ipcheck"),
    }


async def main() -> None:
    async with httpx.AsyncClient(trust_env=False, timeout=10) as c:
        direct = (await c.get("https://api.ipify.org?format=json")).json()["ip"]
    out = {}
    mode = sys.argv[1] if len(sys.argv) > 1 else "both"
    if mode in ("both", "default"):
        out["default_router"] = await run("router as configured", (), 8211, direct)
    if mode in ("both", "raw"):
        out["webrtc_unrestricted"] = await run(
            "WebRTC unrestricted", ("--force-webrtc-ip-handling-policy=default",), 8212, direct
        )
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / f"public_ip_{mode}.json").write_text(
        json.dumps(out, indent=1), encoding="utf-8"
    )
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
