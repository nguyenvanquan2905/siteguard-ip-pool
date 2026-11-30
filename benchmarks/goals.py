"""Which goals of the IP pool hold on public IP-check pages? Real Chrome, several rounds."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import subprocess
import tempfile
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).parent
from cdp import WEBRTC_JS, Page, pipe

from siteguard_ip_pool import (
    ChromiumProxyRouter,
    Criteria,
    IpInventory,
    IpRecord,
    ProxyHealthChecker,
    SessionManager,
)
from siteguard_ip_pool.models import IpType
from siteguard_ip_pool.routing import find_chromium

logging.disable(logging.CRITICAL)
VN = Criteria(country="VN", min_score=90)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
CHECK = [
    ("ipify", "https://api.ipify.org/"),
    ("icanhazip", "https://ipv4.icanhazip.com/"),
    ("ipinfo", "https://ipinfo.io/ip"),
    ("httpbin", "https://httpbin.org/ip"),
]


class Proxy:
    """CONNECT proxy; answers http://*.invalid itself, so no resolver is needed for it."""

    def __init__(self):
        self.hosts, self.port, self.srv, self.writers = [], 0, None, set()

    async def start(self):
        self.srv = await asyncio.start_server(self.handle, "127.0.0.1", 0)
        self.port = self.srv.sockets[0].getsockname()[1]
        return self

    async def kill(self):
        self.srv.close()
        for w in list(self.writers):
            w.close()

    async def handle(self, r, w):
        self.writers.add(w)
        try:
            head = await r.readuntil(b"\r\n\r\n")
            method, target, _ = head.split(b"\r\n", 1)[0].decode().split(" ", 2)
            if method == "CONNECT":
                host, port = target.rsplit(":", 1)
                self.hosts.append(host)
                ur, uw = await asyncio.open_connection(host, int(port))
                self.writers.add(uw)
                w.write(b"HTTP/1.1 200 OK\r\n\r\n")
                await asyncio.gather(pipe(r, uw), pipe(ur, w))
            else:
                self.hosts.append(target)
                w.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n"
                    b"Connection: close\r\n\r\nok"
                )
                await w.drain()
        except Exception:
            pass
        finally:
            w.close()


class Sockets:
    """Samples TCP connections owned by the Chrome started with this profile marker."""

    def __init__(self, marker):
        self.marker, self.remote, self.samples, self.stop = marker, {}, 0, False
        self.pids = set()
        self.t = threading.Thread(target=self.run)

    def find(self):
        q = (
            "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | ?{$_.CommandLine -like '*"
            + self.marker
            + "*'} | %{$_.ProcessId}"
        )
        out = subprocess.run(["powershell", "-NoProfile", "-c", q], capture_output=True, text=True)
        self.pids |= {int(x) for x in out.stdout.split()}

    def run(self):
        while not self.stop:
            out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True)
            self.samples += 1
            for ln in out.stdout.splitlines():
                p = ln.split()
                if (
                    len(p) == 5
                    and p[4].isdigit()
                    and int(p[4]) in self.pids
                    and p[3] != "LISTENING"
                ):
                    if not p[2].startswith("0.0.0.0"):
                        self.remote[p[2]] = self.remote.get(p[2], 0) + 1
            time.sleep(0.05)

    def external(self):
        return {k for k in self.remote if not k.startswith("127.0.0.1")}


def in_dns_cache(name):
    out = subprocess.run(
        ["ipconfig", "/displaydns"], capture_output=True, text=True, errors="replace"
    )
    return name.lower() in out.stdout.lower()


async def direct_chrome():
    prof = Path(tempfile.mkdtemp(prefix="bc-ip-ctl"))
    p = subprocess.Popen(
        [
            find_chromium(),
            "--remote-debugging-port=0",
            f"--user-data-dir={prof}",
            "--headless=new",
            "--no-first-run",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    m = prof / "DevToolsActivePort"
    for _ in range(200):
        await asyncio.sleep(0.1)
        try:
            return p, prof.name, int(m.read_text().split()[0])
        except Exception:
            pass
    raise RuntimeError("chrome")


async def leak_probe(cdp, marker, proxied):
    s = Sockets(marker)
    await asyncio.to_thread(s.find)
    s.t.start()
    pg = await Page.attach(cdp)
    for _, u in CHECK:
        await pg.goto(u)
    await asyncio.to_thread(s.find)
    name = f"leak-{uuid.uuid4().hex[:10]}.invalid"
    await pg.goto(f"http://{name}/")
    await pg.goto(CHECK[0][1])
    r = await pg.call(
        "Runtime.evaluate", expression=WEBRTC_JS, awaitPromise=True, returnByValue=True
    )
    cands = json.loads(r["result"].get("value") or "[]")
    await pg.ws.close()
    s.stop = True
    s.t.join()
    return {
        "pids": len(s.pids),
        "samples": s.samples,
        "external_tcp": len(s.external()),
        "dns_name_in_os_cache": in_dns_cache(name),
        "webrtc_srflx": sum(c["type"] == "srflx" for c in cands),
    }


async def round_(n):
    px = [await Proxy().start() for _ in range(3)]
    inv = IpInventory(
        [
            IpRecord(
                f"IP{i}", f"http://127.0.0.1:{p.port}", country="VN", asn="Viettel", score=98 - i
            )
            for i, p in enumerate(px)
        ]
    )
    sm, router, out = SessionManager(inv), ChromiumProxyRouter(headless=True), {}
    port = lambda l: int(l.proxy_url.rsplit(":", 1)[1])
    byport = {p.port: p for p in px}

    async def visit(lease, urls, hosts=(), live=False):
        h = await router.open(lease, watch_hosts=hosts)
        if live:

            async def on(sig, url):
                await sm.report_ip(lease.ip_id, sig, site="t")

            h.monitor.on_signal = on
        pg = await Page.attach(h.browser_options["cdp_url"])
        res = [await pg.goto(u) for u in urls]
        await pg.ws.close()
        sig = {str(k): v for k, v in h.monitor.counts.items()} if h.monitor else {}
        await h.close()
        return res, sig

    # sticky + one exit address over pages and browser restarts; two sessions at once
    a = await sm.acquire("A", VN, site="t")
    b = await sm.acquire("B", VN, site="t")
    (ra, _), (rb, _) = await asyncio.gather(
        visit(a, [u for _, u in CHECK]), visit(b, [u for _, u in CHECK])
    )
    a2 = await sm.acquire("A", VN, site="t")
    ra2, _ = await visit(a2, [CHECK[0][1]])
    ips = [m.group(0) if (m := IPV4.search(h)) else None for _, h in ra + rb + ra2]
    out["sticky_same_ip_id"] = a2.ip_id == a.ip_id and a2.sticky
    out["pages_ok"] = sum(s == 200 for s, _ in ra + rb + ra2)
    out["pages"] = len(ips)
    out["distinct_exit_addresses"] = len(set(ips))
    hosts = {u.split("/")[2] for _, u in CHECK}
    out["parallel_sessions_distinct_proxy"] = (
        port(a) != port(b)
        and hosts <= set(byport[port(a)].hosts)
        and hosts <= set(byport[port(b)].hosts)
    )

    # detection + failover driven by live responses of httpbin
    seq = []
    for code in (200, 429, 403, 403, 403):
        res, sig = await visit(a, [f"https://httpbin.org/status/{code}"], ("httpbin.org",), True)
        sc, pool = inv.get(a.ip_id).effective("t")
        seq.append([code, res[0][0], sig, round(sc, 1), str(pool)])
    out["detect_sequence"] = seq
    mark = {p.port: len(p.hosts) for p in px}
    f = await sm.acquire("A", VN, site="t")
    out["failover"] = (
        f is not None and f.failover_from == a.ip_id and f.ip_id not in (a.ip_id, b.ip_id)
    )
    await visit(f, [CHECK[0][1]])
    out["after_failover_old_proxy_requests"] = len(byport[port(a)].hosts) - mark[port(a)]
    out["after_failover_new_proxy_used"] = "api.ipify.org" in byport[port(f)].hosts[mark[port(f)] :]

    # fail closed: proxy dies in mid-session
    h = await router.open(f)
    pg = await Page.attach(h.browser_options["cdp_url"])
    ok = (await pg.goto(CHECK[0][1]))[0]
    await byport[port(f)].kill()
    st, _ = await pg.goto(CHECK[1][1])
    r = await pg.call(
        "Runtime.evaluate", expression="document.documentElement.innerText", returnByValue=True
    )
    txt = r["result"].get("value", "")
    await pg.ws.close()
    await h.close()
    out["fail_closed"] = {
        "before": ok,
        "after_status": st,
        "ip_shown": bool(IPV4.search(txt)),
        "error": (re.search(r"ERR_\w+", txt) or [None])[0],
    }

    # leaks
    h = await router.open(b)
    prof = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-c",
            "(Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | ?{$_.CommandLine -match"
            f" 'proxy-server=http://127.0.0.1:{port(b)}' -and $_.CommandLine -notmatch '--type='"
            " }).CommandLine",
        ],
        capture_output=True,
        text=True,
    ).stdout
    marker = re.search(r"bc-ip-\w+", prof).group(0)
    out["leak_pool"] = await leak_probe(h.browser_options["cdp_url"], marker, True)
    await h.close()
    p, marker, cport = await direct_chrome()
    out["leak_control_no_proxy"] = await leak_probe(f"http://127.0.0.1:{cport}", marker, False)
    p.terminate()

    # health check on a real echo service: two live proxies share one real exit, one is dead
    for ip in inv.all():
        ip.health_failures = 0
    rep = await ProxyHealthChecker(sm).run_once()
    out["health"] = {
        "ok": len(rep.ok),
        "failed": sorted(rep.failed),
        "dead": f.ip_id,
        "shared_groups": [sorted(v) for v in rep.shared_exit.values()],
    }
    for p in px:
        await p.kill()
    return out


async def metadata():
    import httpx

    async with httpx.AsyncClient(timeout=15) as c:
        i = (await c.get("https://ipinfo.io/json")).json()
        a = (await c.get("https://api.ipapi.is/")).json()
    return {
        "ipinfo_country": i.get("country"),
        "ipinfo_org": i.get("org"),
        "ipapi": {
            k: a.get(k)
            for k in ("is_datacenter", "is_proxy", "is_vpn", "is_tor", "is_abuser", "is_mobile")
        },
        "ipapi_asn": a.get("asn")
        if isinstance(a.get("asn"), str)
        else (a.get("asn") or {}).get("org"),
        "same_ip": i.get("ip") == a.get("ip"),
    }


async def false_metadata():
    """Inventory says US / AWS / datacenter; the exit is really VN. Does anything notice?"""
    p = await Proxy().start()
    sm = SessionManager(
        IpInventory(
            [
                IpRecord(
                    "X",
                    f"http://127.0.0.1:{p.port}",
                    country="US",
                    asn="AWS",
                    ip_type=IpType.DATACENTER,
                    score=98,
                )
            ]
        )
    )
    rep = await ProxyHealthChecker(sm).run_once()
    lease = await sm.acquire("S", Criteria(country="US"))
    await p.kill()
    return {"health_ok": rep.ok, "leased_as_US": lease is not None}


async def main():
    res = {"metadata": await metadata(), "false_metadata": await false_metadata(), "rounds": []}
    for n in range(3):
        try:
            res["rounds"].append(await round_(n))
        except Exception as e:
            import traceback

            traceback.print_exc()
            res["rounds"].append({"crash": repr(e)})
        print("round", n, json.dumps(res["rounds"][-1]), flush=True)
    print(json.dumps({k: res[k] for k in ("metadata", "false_metadata")}))
    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "goals.json").write_text(json.dumps(res, indent=1))


asyncio.run(main())
