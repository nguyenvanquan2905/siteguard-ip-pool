"""CONNECT proxy and a minimal CDP page client used by the browser benchmarks."""

from __future__ import annotations

import asyncio
import itertools
import json
import urllib.request
from collections import defaultdict

import websockets

HITS: dict[int, list[str]] = defaultdict(list)  # proxy port -> hosts tunnelled


# --- tiny HTTP/CONNECT forward proxy (stand-in for 3proxy / mubeng) ------------
async def pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()


def make_handler(port: int):
    async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        try:
            head = await cr.readuntil(b"\r\n\r\n")
        except Exception:
            cw.close()
            return
        line = head.split(b"\r\n", 1)[0].decode()
        method, target, _ = line.split(" ", 2)
        if method == "CONNECT":
            host, p = target.rsplit(":", 1)
            HITS[port].append(host)
            ur, uw = await asyncio.open_connection(host, int(p))
            cw.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await cw.drain()
        else:  # plain http: http://host/path
            from urllib.parse import urlsplit

            u = urlsplit(target)
            HITS[port].append(u.hostname or "?")
            ur, uw = await asyncio.open_connection(u.hostname, u.port or 80)
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            uw.write(head.replace(target.encode(), path.encode(), 1))
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))

    return handle


# --- minimal CDP client -----------------------------------------------------------
class Page:
    def __init__(self, ws) -> None:
        self.ws, self.ids, self.events = ws, itertools.count(1), []

    @classmethod
    async def attach(cls, cdp_url: str) -> Page:
        targets = json.loads(urllib.request.urlopen(f"{cdp_url}/json/list").read())
        page = next(t for t in targets if t["type"] == "page")
        ws = await websockets.connect(page["webSocketDebuggerUrl"], max_size=50_000_000)
        self = cls(ws)
        await self.call("Network.enable")
        await self.call("Page.enable")
        return self

    async def call(self, method: str, **params):
        mid = next(self.ids)
        await self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        while True:
            msg = json.loads(await self.ws.recv())
            if msg.get("id") == mid:
                return msg.get("result", {})
            self.events.append(msg)

    async def goto(self, url: str) -> tuple[int | None, str]:
        self.events.clear()
        await self.call("Page.navigate", url=url)
        status = None
        deadline = asyncio.get_running_loop().time() + 25
        while asyncio.get_running_loop().time() < deadline:
            for e in self.events:
                if (
                    e.get("method") == "Network.responseReceived"
                    and e["params"]["type"] == "Document"
                ):
                    status = status or e["params"]["response"]["status"]
                if e.get("method") == "Page.loadEventFired" and status is not None:
                    await asyncio.sleep(1.5)  # let captcha iframes render
                    html = (
                        await self.call(
                            "Runtime.evaluate",
                            expression="document.documentElement.outerHTML",
                            returnByValue=True,
                        )
                    )["result"].get("value", "")
                    return status, html
            self.events.clear()
            try:
                self.events.append(json.loads(await asyncio.wait_for(self.ws.recv(), 1)))
            except asyncio.TimeoutError:
                pass
        return status, ""


WEBRTC_JS = """
new Promise(done => {
  const found = [];
  const pc = new RTCPeerConnection({iceServers: [{urls: 'stun:stun.l.google.com:19302'}]});
  pc.createDataChannel('x');
  pc.onicecandidate = e => {
    if (!e.candidate) { pc.close(); done(JSON.stringify(found)); return; }
    const p = e.candidate.candidate.split(' ');
    found.push({type: p[7], protocol: p[2], address: p[4]});
  };
  pc.createOffer().then(o => pc.setLocalDescription(o));
  setTimeout(() => { pc.close(); done(JSON.stringify(found)); }, 6000);
})
"""
