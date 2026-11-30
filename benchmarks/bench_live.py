"""Real Chrome + CDP monitor against the local ground-truth site. Writes results/live.json."""

from __future__ import annotations

import asyncio
import json
import logging
import statistics
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent

from cdp import Page  # noqa: E402
from infra import Proxy, Site  # noqa: E402

from siteguard_ip_pool import (  # noqa: E402
    ChromiumProxyRouter,
    Criteria,
    IpInventory,
    IpRecord,
    ReputationEngine,
    SessionManager,
    Signal,
)
from siteguard_ip_pool.routing import find_chromium  # noqa: E402

logging.disable(logging.CRITICAL)
WATCH = ("booking.test",)
REPS = 5

# ground truth, per monitor spec: top-level document, XHR/fetch 429, cf-mitigated challenge
CASES: dict[str, list[Signal]] = {
    "ok": [Signal.GOOD],
    "block": [Signal.BLOCK],
    "rate": [Signal.RATE_LIMIT],
    "cf": [Signal.SUSPICIOUS],
    "notfound": [],
    "err": [],
    "redirect": [Signal.GOOD],
    "assets": [Signal.GOOD],  # 10 x 200 + 1 x 403 image on the site: only the document counts
    "xhr429": [Signal.GOOD, Signal.RATE_LIMIT],
    "xhr403": [Signal.GOOD],
    "thirdparty": [Signal.GOOD],  # other.test iframe 403 is not the site
    "iframe_same": [Signal.GOOD],  # same-site iframe 403: not a top-level document
    "soft_block": [Signal.BLOCK],
    "soft_captcha": [Signal.SUSPICIOUS],
    "soft_rate": [Signal.RATE_LIMIT],
    "article": [Signal.GOOD],
    "form_widget": [Signal.GOOD],
    "big": [Signal.GOOD],
}


def pct(xs, p):
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def dist(xs):
    return {
        "n": len(xs),
        "mean": round(statistics.fmean(xs), 2),
        "p50": round(pct(xs, 0.5), 2),
        "p95": round(pct(xs, 0.95), 2),
        "max": round(max(xs), 2),
    }


async def main() -> None:
    site = Site()
    await site.start()
    proxies = [Proxy(site) for _ in range(3)]
    for p in proxies:
        await p.start()
    for i, p in enumerate(proxies):
        site.exits[str(p.port)] = f"203.0.113.{10 + i}"
    inv = IpInventory(
        [
            IpRecord(
                f"IP{i}", f"http://127.0.0.1:{p.port}", country="VN", asn="Viettel", score=98 - i
            )
            for i, p in enumerate(proxies)
        ]
    )
    sm = SessionManager(inv)
    res: dict = {"chrome": find_chromium(), "reps_per_case": REPS}

    # --- A. route overhead --------------------------------------------------------------
    lease = await sm.acquire("OVH", Criteria(), site="bench")
    for label, mon in (("with_monitor", True), ("no_monitor", False)):
        router = ChromiumProxyRouter(headless=True, monitor=mon)
        opens, closes = [], []
        for _ in range(10):
            t = time.perf_counter()
            h = await router.open(lease, watch_hosts=WATCH)
            opens.append((time.perf_counter() - t) * 1000)
            assert (h.monitor is not None) == mon
            t = time.perf_counter()
            await h.close()
            closes.append((time.perf_counter() - t) * 1000)
        res[f"A_route_open_ms_{label}"] = dist(opens)
        res[f"A_route_close_ms_{label}"] = dist(closes)
    await sm.release("OVH")

    # --- B. detection accuracy + latency -------------------------------------------------
    lease = await sm.acquire("DET", Criteria(), site="bench")
    router = ChromiumProxyRouter(headless=True)
    handle = await router.open(lease, watch_hosts=WATCH)
    page = await Page.attach(handle.browser_options["cdp_url"])
    observed: dict[str, list[list[Signal]]] = {k: [] for k in CASES}
    lat_detect, lat_scored, unmatched = [], [], 0
    current: list = []

    async def on_signal(sig: Signal, url: str) -> None:
        t = time.perf_counter()
        current.append((sig, url, t))
        await sm.report_ip(lease.ip_id, sig, site=f"b-{kind}")
        lat_scored.append((time.perf_counter() - t) * 1000)

    handle.monitor.on_signal = on_signal
    for rep in range(REPS):
        for kind in CASES:
            current = []
            mark = len(site.hits)
            await page.goto(f"http://booking.test/{kind}?n={rep}")
            await asyncio.sleep(0.5)  # late XHRs
            observed[kind].append([s for s, _, _ in current])
            hits = site.hits[mark:]
            for sig, url, t in current:
                path = url.split("booking.test", 1)[1].split("?")[0]
                match = [
                    h for h in hits if h.host == "booking.test" and h.path == path and h.t_sent <= t
                ]
                if match:
                    lat_detect.append((t - match[-1].t_sent) * 1000)
                else:
                    unmatched += 1
    await page.ws.close()
    await handle.close()

    tp = fp = fn = 0
    per_case = {}
    confusion: Counter = Counter()
    for kind, exp in CASES.items():
        ok_runs = 0
        for got in observed[kind]:
            e, g = Counter(exp), Counter(got)
            tp += sum((e & g).values())
            fp += sum((g - e).values())
            fn += sum((e - g).values())
            ok_runs += e == g
            for s in (g - e).elements():
                confusion[f"extra {s} on {kind}"] += 1
            for s in (e - g).elements():
                confusion[f"missed {s} on {kind}"] += 1
        per_case[kind] = {
            "expected": [str(s) for s in exp],
            "exact_runs": f"{ok_runs}/{REPS}",
            "observed_first": [str(s) for s in observed[kind][0]],
        }
    # score consistency: replay ground truth in a fresh engine, compare with live score
    drift = {}
    for kind, exp in CASES.items():
        ref_inv = IpInventory([IpRecord("R", "x", score=lease.score)])
        eng = ReputationEngine(ref_inv)
        for _ in range(REPS):
            for s in exp:
                eng.apply("R", s, site="k")
        live = inv.get(lease.ip_id).sites.get(f"b-{kind}")
        ref = ref_inv.get("R").sites.get("k")
        drift[kind] = round((live.score if live else 100.0) - (ref.score if ref else 100.0), 3)
    res["B_detection"] = {
        "navigations": REPS * len(CASES),
        "expected_signals": tp + fn,
        "true_pos": tp,
        "false_pos": fp,
        "false_neg": fn,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "errors": dict(confusion),
        "per_case": per_case,
        "latency_response_to_signal_ms": dist(lat_detect) if lat_detect else None,
        "latency_signal_to_score_saved_ms": dist(lat_scored) if lat_scored else None,
        "signals_without_server_match": unmatched,
        "score_drift_vs_ground_truth": drift,
    }

    # --- C. routing: every request leaves through the leased proxy -------------------------
    res["B_ip_after_detection"] = {i.ip_id: (round(i.score, 1), str(i.status)) for i in inv.all()}
    print(json.dumps(res["B_detection"], indent=1, default=str), flush=True)
    # fresh pool for routing (detection run pushed IP0's overall score down on purpose)
    sm = SessionManager(
        IpInventory(
            [
                IpRecord(f"IP{i}", f"http://127.0.0.1:{p.port}", country="VN", score=98 - i)
                for i, p in enumerate(proxies)
            ]
        )
    )
    routing = []
    for i in range(3):
        lease_i = await sm.acquire(f"ROUTE{i}", Criteria(), site="route")
        h = await ChromiumProxyRouter(headless=True).open(lease_i, watch_hosts=WATCH)
        pg = await Page.attach(h.browser_options["cdp_url"])
        mark = len(site.hits)
        await pg.goto(f"http://booking.test/assets?route={i}")
        await pg.goto(f"http://127.0.0.1:{site.port}/ok?loopback={i}")
        _, body = await pg.goto("http://echo.test/ip")
        await pg.ws.close()
        await h.close()
        hits = site.hits[mark:]
        want = lease_i.proxy_url.rsplit(":", 1)[1]
        routing.append(
            {
                "ip": lease_i.ip_id,
                "requests": len(hits),
                "via_leased_proxy": sum(h.egress == want for h in hits),
                "via_other_proxy": sum(h.egress not in (None, want) for h in hits),
                "direct_leaks": sum(h.egress is None for h in hits),
                "exit_seen_by_site": body[body.find("{") : body.find("}") + 1],
            }
        )
    res["C_routing"] = routing
    res["C_proxy_request_counts"] = {f"IP{i}": p.requests for i, p in enumerate(proxies)}

    (HERE / "results").mkdir(exist_ok=True)
    (HERE / "results" / "live.json").write_text(
        json.dumps(res, indent=1, default=str), encoding="utf-8"
    )
    print(json.dumps(res, indent=1, default=str))
    for p in proxies:
        p.close()
    site.close()


if __name__ == "__main__":
    asyncio.run(main())
