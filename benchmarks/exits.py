"""Does a failover really change the address, and are declared facts verified?

Real Chrome. Exits: this machine's connection (two proxies) and, when the port of a local
SOCKS5 proxy leaving through another address is given, that one. Nothing is printed of an
address but a short hash.

    python exits.py [socks5-port]
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).parent
from cdp import Page, pipe

from siteguard_ip_pool import (
    ChromiumProxyRouter,
    Criteria,
    IpAllocator,
    IpInventory,
    IpRecord,
    ProxyHealthChecker,
    ReputationEngine,
    SessionManager,
)
from siteguard_ip_pool.models import IpType

logging.disable(logging.CRITICAL)
SALT = os.urandom(16)  # addresses cannot be recovered from the printed tags
WARP = int(sys.argv[1]) if len(sys.argv) > 1 else None
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
tag = lambda ip: hashlib.sha256(SALT + ip.encode()).hexdigest()[:6] if ip else None  # never print IPs


async def socks(host, port):
    r, w = await asyncio.open_connection("127.0.0.1", WARP)
    w.write(b"\x05\x01\x00")
    assert (await r.readexactly(2)) == b"\x05\x00"
    h = host.encode()
    w.write(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + struct.pack(">H", port))
    head = await r.readexactly(4)
    assert head[1] == 0, head
    await r.readexactly({1: 4, 4: 16}[head[3]] + 2)
    return r, w


class Proxy:
    def __init__(self, warp):
        self.warp = warp

    async def start(self):
        self.srv = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.srv.sockets[0].getsockname()[1]
        return self

    async def handle(self, r, w):
        try:
            head = await r.readuntil(b"\r\n\r\n")
            method, target, _ = head.split(b"\r\n", 1)[0].decode().split(" ", 2)
            assert method == "CONNECT"
            host, port = target.rsplit(":", 1)
            ur, uw = await (
                socks(host, int(port)) if self.warp else asyncio.open_connection(host, int(port))
            )
            w.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await asyncio.gather(pipe(r, uw), pipe(ur, w))
        except Exception:
            pass
        finally:
            w.close()


def manager(recs):
    inv = IpInventory(recs)
    rep = ReputationEngine(inv)
    return SessionManager(inv, reputation=rep, allocator=IpAllocator(inv, rep, verified_only=True))


async def seen(lease, urls=("https://api.ipify.org/",), sm=None):
    h = await ChromiumProxyRouter(headless=True).open(lease, watch_hosts=("httpbin.org",))
    if sm is not None and h.monitor:

        async def on(sig, url):
            await sm.report_ip(lease.ip_id, sig, site="t")

        h.monitor.on_signal = on
    pg = await Page.attach(h.browser_options["cdp_url"])
    out = [await pg.goto(u) for u in urls]
    await pg.ws.close()
    await h.close()
    m = IPV4.search(out[0][1])
    return m.group(0) if m else None, [s for s, _ in out]


async def failover(with_warp):
    a, b = await Proxy(False).start(), await Proxy(False).start()
    recs = [
        IpRecord("A", f"http://127.0.0.1:{a.port}", country="VN", asn="Viettel", score=98),
        IpRecord("B", f"http://127.0.0.1:{b.port}", country="VN", asn="Viettel", score=97),
    ]
    if with_warp:
        c = await Proxy(True).start()
        recs.append(
            IpRecord("C", f"http://127.0.0.1:{c.port}", score=92, ip_type=IpType.DATACENTER)
        )
    sm = manager(recs)
    rep = await ProxyHealthChecker(sm).run_once()
    first = await sm.acquire("S", Criteria(), site="t")
    ip1, _ = await seen(first)
    _, st = await seen(first, ["https://httpbin.org/status/403"] * 3, sm)
    pool = str(sm.inventory.get(first.ip_id).effective("t")[1])
    nxt = await sm.acquire("S", Criteria(), site="t")
    ip2 = (await seen(nxt))[0] if nxt else None
    fresh = await sm.acquire("S2", Criteria(), site="t")
    ip3 = (await seen(fresh))[0] if fresh else None
    return {
        "health_ok": sorted(rep.ok),
        "shared": [sorted(v) for v in rep.shared_exit.values()],
        "first": first.ip_id,
        "addr1": tag(ip1),
        "403s": st,
        "pool": pool,
        "next": nxt and nxt.ip_id,
        "addr2": tag(ip2),
        "address_changed": bool(ip2) and ip1 != ip2,
        "new_session_got_banned_address": bool(ip3) and ip3 == ip1,
    }


async def facts():
    import httpx

    px = {
        "LIE_US": await Proxy(False).start(),
        "LIE_VN_RES": await Proxy(True).start(),
        "TRUE_VN": await Proxy(False).start(),
    }
    if WARP is None:
        del px["LIE_VN_RES"]
    decl = {
        "LIE_US": ("US", "AWS", IpType.DATACENTER),
        "LIE_VN_RES": ("VN", "Viettel", IpType.RESIDENTIAL),
        "TRUE_VN": ("VN", "Viettel", IpType.RESIDENTIAL),
    }
    truth = {}
    for n, p in px.items():
        async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{p.port}", timeout=20) as c:
            j = (await c.get("https://ipinfo.io/json")).json()
            truth[n] = (j.get("country"), j.get("org"), tag(j.get("ip")))
    out = {"truth": truth}
    mk = lambda n: IpRecord(
        n,
        f"http://127.0.0.1:{px[n].port}",
        country=decl[n][0],
        asn=decl[n][1],
        ip_type=decl[n][2],
        score=98,
    )
    for n in px:
        sm = manager([mk(n)])
        rep = await ProxyHealthChecker(sm).run_once()
        res = Criteria(country="VN", ip_types=(IpType.RESIDENTIAL,), asn_deny=("cloudflare",))
        out[n] = {
            "health_ok": rep.ok == [n],
            "flagged": getattr(rep, "mismatch", {}).get(n),
            "leased_as_US": await sm.acquire("u", Criteria(country="US")) is not None,
        }
        await sm.release("u")
        out[n]["leased_as_VN_residential"] = await sm.acquire("v", res) is not None
    sm = manager([mk("TRUE_VN")])
    out["leased_before_any_health_check"] = (
        await sm.acquire("z", Criteria(country="VN")) is not None
    )
    return out


async def main():
    res = {}
    jobs = [("no_other_exit", failover(False)), ("facts", facts())]
    if WARP is not None:
        jobs.append(("with_other_exit", failover(True)))
    for name, coro in jobs:
        try:
            res[name] = await asyncio.wait_for(coro, 150)
        except Exception as e:
            res[name] = {"crash": repr(e)[:200]}
    print(json.dumps(res), flush=True)


asyncio.run(main())
