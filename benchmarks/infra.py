"""Local ground-truth infra: a fake booking site + forward proxies that tag their egress."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

SITE_HOSTS = {"booking.test", "other.test", "echo.test", "127.0.0.1"}


@dataclass
class Hit:
    t_sent: float  # perf_counter right before the response bytes are written
    host: str
    path: str
    egress: str | None  # proxy port that carried it; None = came direct (leak)
    status: int


@dataclass
class Site:
    port: int = 0
    exits: dict[str, str] = field(default_factory=dict)  # proxy port -> public exit address
    hits: list[Hit] = field(default_factory=list)
    server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    def close(self) -> None:
        if self.server:
            self.server.close()

    async def _handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            head = (await r.readuntil(b"\r\n\r\n")).decode("latin-1")
        except Exception:
            w.close()
            return
        lines = head.split("\r\n")
        _, target, _ = lines[0].split(" ", 2)
        headers = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        host = headers.get("host", "").split(":")[0]
        u = urlsplit(target)
        path = u.path
        status, extra, body = self.route(host, path, parse_qs(u.query), headers)
        reason = {
            200: "OK",
            302: "Found",
            403: "Forbidden",
            404: "Not Found",
            429: "Too Many Requests",
            500: "Internal Server Error",
        }.get(status, "X")
        data = body.encode()
        hdr = [
            f"HTTP/1.1 {status} {reason}",
            "Connection: close",
            "Cache-Control: no-store",
            f"Content-Length: {len(data)}",
            *extra,
        ]
        if not any(h.lower().startswith("content-type") for h in extra):
            hdr.append("Content-Type: text/html; charset=utf-8")
        self.hits.append(Hit(time.perf_counter(), host, path, headers.get("x-egress"), status))
        w.write(("\r\n".join(hdr) + "\r\n\r\n").encode() + data)
        try:
            await w.drain()
        finally:
            w.close()

    def route(self, host, path, q, headers):  # noqa: C901 — one table of test pages
        html = lambda inner: f"<!doctype html><html><body>{inner}</body></html>"  # noqa: E731
        if host == "echo.test" and path == "/ip":
            ip = self.exits.get(headers.get("x-egress", ""), "direct")
            return 200, ["Content-Type: application/json"], json.dumps({"ip": ip})
        if path == "/ok":
            return 200, [], html("ok")
        if path == "/block":
            return 403, [], html("Access Denied")
        if path == "/rate":
            return 429, [], html("Too Many Requests")
        if path == "/cf":
            return 403, ["cf-mitigated: challenge"], html("Just a moment...")
        if path == "/notfound":
            return 404, [], html("not found")
        if path == "/err":
            return 500, [], html("server error")
        if path == "/redirect":
            return 302, ["Location: /ok?r=1"], ""
        if path == "/asset":
            code = 403 if q.get("deny") else 200
            return (
                code,
                ["Content-Type: image/svg+xml"],
                "<svg xmlns='http://www.w3.org/2000/svg'/>",
            )
        if path == "/assets":  # 10 good sub-resources + 1 denied image on the site host
            imgs = "".join(f"<img src='/asset?i={i}'>" for i in range(10))
            return 200, [], html(imgs + "<img src='/asset?deny=1'>")
        if path == "/api":
            code = int(q.get("code", ["200"])[0])
            return code, ["Content-Type: application/json"], "{}"
        if path in ("/xhr429", "/xhr403"):
            code = path[-3:]
            js = f"<script>fetch('/api?code={code}').then(()=>document.title='done')</script>"
            return 200, [], html(js)
        if path == "/thirdparty":  # third-party iframe that is denied
            return 200, [], html("<iframe src='http://other.test/block'></iframe>")
        if path == "/iframe_same":  # same-site iframe that is denied
            return 200, [], html("<iframe src='/block?f=1'></iframe>")
        if path == "/captcha_widget":  # booking form with an embedded captcha widget
            return (
                200,
                [],
                html(
                    "<form><div class='g-recaptcha'></div></form>"
                    "<iframe src='http://other.test/ok?recaptcha=1'></iframe>"
                ),
            )
        if path == "/soft_block":
            return 200, [], "<title>Access Denied</title><h1>Access Denied</h1>Reference #18.x"
        if path == "/soft_captcha":
            return 200, [], html("<form><div class='g-recaptcha'></div><button>OK</button></form>")
        if path == "/soft_rate":
            return 200, [], html("<h1>Too Many Requests</h1>")
        if path == "/article":
            return (
                200,
                [],
                html("<h1>Access denied: cach xu ly</h1><p>" + "noi dung bai viet " * 200),
            )
        if path == "/form_widget":
            return (
                200,
                [],
                html(
                    "<form><input name=ten><input name=sdt><div class='g-recaptcha'></div></form>"
                ),
            )
        if path == "/big":
            return 200, [], html("<p>" + "x" * 900000 + "</p>")
        return 404, [], html("?")


async def _pipe(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except Exception:
        pass
    finally:
        w.close()


@dataclass
class Proxy:
    site: Site
    port: int = 0
    requests: int = 0
    server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    def close(self) -> None:
        if self.server:
            self.server.close()

    async def _handle(self, cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
        try:
            head = await cr.readuntil(b"\r\n\r\n")
        except Exception:
            cw.close()
            return
        line, rest = head.split(b"\r\n", 1)
        method, target, ver = line.decode().split(" ", 2)
        if method == "CONNECT":  # no TLS on the test site: refuse, Chrome falls back to http
            cw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await cw.drain()
            cw.close()
            return
        u = urlsplit(target)
        if (u.hostname or "") not in SITE_HOSTS:
            cw.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            cw.close()
            return
        self.requests += 1
        ur, uw = await asyncio.open_connection("127.0.0.1", self.site.port)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        uw.write(
            f"{method} {path} {ver}\r\n".encode() + f"X-Egress: {self.port}\r\n".encode() + rest
        )
        await uw.drain()
        await _pipe(ur, cw)
        uw.close()
