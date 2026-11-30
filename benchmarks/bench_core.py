"""Benchmarks of the IP pool core (no browser). Writes results to core.json."""

from __future__ import annotations

import asyncio
import json
import logging
import random
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from siteguard_ip_pool import (  # noqa: E402
    Criteria,
    IpAllocator,
    IpInventory,
    IpRecord,
    IpType,
    JsonFileBackend,
    JsonFileSessionStore,
    Pool,
    ProxyHealthChecker,
    ReputationEngine,
    SessionManager,
    Signal,
    httpx_probe,
)
from siteguard_ip_pool.clock import FakeClock  # noqa: E402

logging.disable(logging.CRITICAL)  # logging cost is not what we measure
OUT = Path(__file__).parent / "results"
OUT.mkdir(exist_ok=True)


def pct(xs: list[float], p: float) -> float:
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    lo, hi = int(k), min(int(k) + 1, len(xs) - 1)
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def dist_ms(ns: list[int]) -> dict[str, float]:
    ms = [x / 1e6 for x in ns]
    return {
        "n": len(ms),
        "mean": round(statistics.fmean(ms), 4),
        "p50": round(pct(ms, 0.5), 4),
        "p95": round(pct(ms, 0.95), 4),
        "p99": round(pct(ms, 0.99), 4),
        "max": round(max(ms), 4),
    }


def ip(ip_id: str, score: float = 100.0, **kw) -> IpRecord:
    kw.setdefault("country", "VN")
    kw.setdefault("asn", "Viettel")
    return IpRecord(
        ip_id=ip_id, proxy_url=kw.pop("proxy_url", "http://127.0.0.1:1"), score=score, **kw
    )


# --- 1. transitions: how many signals until Warning / Quarantine ------------------------
def bench_transitions() -> dict:
    out = {}
    for start in (100.0, 95.0, 90.0):
        for sig in (
            Signal.TIMEOUT,
            Signal.SUSPICIOUS,
            Signal.RATE_LIMIT,
            Signal.BLOCK,
            Signal.PROXY_ERROR,
        ):
            inv = IpInventory([ip("A", start)], clock=FakeClock())
            for r in inv.all():
                r.site("s").score = start
            eng = ReputationEngine(inv)
            n, to_warn, to_q, trail = 0, None, None, []
            while to_q is None and n < 500:
                n += 1
                ch = eng.apply("A", sig, site="s")
                trail.append(ch["score_after"])
                if to_warn is None and ch["pool_after"] != "active":
                    to_warn = n
                if ch["pool_after"] == "quarantine":
                    to_q = n
            rec = inv.get("A")
            out[f"{sig}@{int(start)}"] = {
                "to_warning": to_warn,
                "to_quarantine": to_q,
                "site_scores": trail[:8],
                "overall_after": round(rec.score, 1),
                "overall_pool": str(rec.status),
            }
    # GOOD signals needed to climb back from 79 (Warning) to > 80 (Active), per site
    inv = IpInventory([ip("A")], clock=FakeClock())
    inv.get("A").site("s").score = 79.0
    eng = ReputationEngine(inv)
    eng.apply("A", Signal.GOOD, site="s")  # first call also re-files the rep
    n = 1
    while inv.get("A").effective("s")[1] != Pool.ACTIVE:
        eng.apply("A", Signal.GOOD, site="s")
        n += 1
    out["GOOD_79_to_active"] = n
    return out


# --- 2. healing over time -----------------------------------------------------------------
async def bench_healing() -> dict:
    res = {}
    for start in (70.0, 50.0, 30.0, 0.0):
        clock = FakeClock()
        inv = IpInventory([ip("A", start)], clock=clock)
        async with inv.transaction():
            pass
        first = str(inv.get("A").status)
        hours, seen = 0, {first: 0}
        while inv.get("A").status != Pool.ACTIVE and hours < 24 * 10:
            clock.advance(3600)
            hours += 1
            async with inv.transaction():
                pass
            seen.setdefault(str(inv.get("A").status), hours)
        res[f"overall_{int(start)}"] = {
            "initial_pool": first,
            "hours_to": seen,
            "final_score": round(inv.get("A").score, 1),
        }
    return res


# --- 3. allocator / session performance on 1000 IPs ---------------------------------------
def inventory_1000(seed: int = 7) -> list[IpRecord]:
    rnd = random.Random(seed)
    kinds = [IpType.RESIDENTIAL] * 500 + [IpType.MOBILE] * 200 + [IpType.DATACENTER] * 300
    asns = ["Viettel", "VNPT", "FPT", "AWS", "Azure"]
    return [
        ip(
            f"IP{i:04d}",
            round(rnd.uniform(85, 100), 1),
            ip_type=t,
            country=rnd.choice(["VN"] * 7 + ["SG", "US", "JP"]),
            asn=rnd.choice(asns),
        )
        for i, t in enumerate(kinds)
    ]


async def bench_perf() -> dict:
    res = {}
    for name, mk in (
        ("memory", lambda d, c: IpInventory(inventory_1000(), clock=c)),
        (
            "json_file",
            lambda d, c: IpInventory(
                inventory_1000(), backend=JsonFileBackend(d / "ips.json"), clock=c
            ),
        ),
    ):
        tmp = Path(tempfile.mkdtemp())
        clock = FakeClock()
        inv = mk(tmp, clock)
        await inv.flush()
        store = JsonFileSessionStore(tmp / "s.json") if name == "json_file" else None
        sm = SessionManager(inv, store=store)
        crit = Criteria(
            country="VN",
            ip_types=(IpType.RESIDENTIAL, IpType.MOBILE),
            min_score=90,
            asn_deny=("aws", "azure"),
        )
        n_new = 200 if name == "json_file" else 300
        new, sticky, report = [], [], []
        for i in range(n_new):
            clock.advance(2)
            t = time.perf_counter_ns()
            lease = await sm.acquire(f"S{i}", crit, site="pasgo")
            new.append(time.perf_counter_ns() - t)
            assert lease is not None
        for i in range(n_new):
            clock.advance(2)
            t = time.perf_counter_ns()
            lease = await sm.acquire(f"S{i}", crit, site="pasgo")
            sticky.append(time.perf_counter_ns() - t)
            assert lease is not None and lease.sticky
        for i in range(n_new):
            clock.advance(2)
            t = time.perf_counter_ns()
            await sm.report(f"S{i}", Signal.GOOD, site="pasgo")
            report.append(time.perf_counter_ns() - t)
        mapping = await sm.store.all()
        loads = Counter(mapping.values())
        res[name] = {
            "acquire_new_ms": dist_ms(new),
            "acquire_sticky_ms": dist_ms(sticky),
            "report_ms": dist_ms(report),
            "sessions": len(mapping),
            "max_sessions_on_one_ip": max(loads.values()),
            "inventory_file_kb": round((tmp / "ips.json").stat().st_size / 1024, 1)
            if name == "json_file"
            else None,
        }
    # pure allocator pick cost (no persistence) on 1000 IPs
    inv = IpInventory(inventory_1000(), clock=FakeClock())
    alloc = IpAllocator(inv, ReputationEngine(inv))
    crit = Criteria(country="VN", ip_types=(IpType.RESIDENTIAL,), min_score=90)
    ns = []
    for _ in range(500):
        t = time.perf_counter_ns()
        alloc.pick(crit, site="pasgo")
        ns.append(time.perf_counter_ns() - t)
    res["allocator_pick_1000ips_ms"] = dist_ms(ns)
    return res


# --- 4. isolation simulation ---------------------------------------------------------------
async def simulate(seed: int, steps: int = 300) -> dict:
    """200 VN IPs; ground truth decides what the site answers each IP.

    banned (20): 403 always · throttled (20): 429 with p=0.30, else 200 ·
    clean (160): 200, TIMEOUT p=0.01, CAPTCHA p=0.005.
    50 concurrent sessions, 5 page loads per step, a session lasts 10 steps; 60 s / step.
    """
    rnd = random.Random(seed)
    clock = FakeClock()
    kinds = ["banned"] * 20 + ["throttled"] * 20 + ["clean"] * 160
    rnd.shuffle(kinds)
    truth = {f"IP{i:03d}": k for i, k in enumerate(kinds)}
    inv = IpInventory([ip(i, round(rnd.uniform(91, 100), 1)) for i in truth], clock=clock)
    sm = SessionManager(inv)
    crit = Criteria(country="VN", min_score=90)

    def answer(kind: str) -> Signal:
        x = rnd.random()
        if kind == "banned":
            return Signal.BLOCK
        if kind == "throttled":
            return Signal.RATE_LIMIT if x < 0.30 else Signal.GOOD
        if x < 0.01:
            return Signal.TIMEOUT
        if x < 0.015:
            return Signal.SUSPICIOUS
        return Signal.GOOD

    sessions = {f"T0-{k}": 0 for k in range(50)}
    served = Counter()  # (kind) -> requests
    signals_by_phase = {"first_30": Counter(), "last_30": Counter()}
    blocked_before_q: Counter = Counter()  # banned ip -> 403s served before quarantine
    q_at: dict[str, int] = {}
    acquires = sticky = failovers = no_ip = 0
    for step in range(steps):
        for sid in list(sessions):
            lease = await sm.acquire(sid, crit, site="pasgo")
            acquires += 1
            if lease is None:
                no_ip += 1
                continue
            sticky += lease.sticky
            failovers += lease.failover_from is not None
            for _ in range(5):
                kind = truth[lease.ip_id]
                sig = answer(kind)
                served[kind] += 1
                phase = "first_30" if step < 30 else "last_30" if step >= steps - 30 else None
                if phase:
                    signals_by_phase[phase][sig] += 1
                if kind == "banned" and lease.ip_id not in q_at:
                    blocked_before_q[lease.ip_id] += 1
                ch = await sm.report(sid, sig, site="pasgo")
                if ch and ch["pool_after"] == "quarantine":
                    q_at.setdefault(lease.ip_id, step)
                    break  # GuardedBrowserControl stops the attempt on a block
            sessions[sid] += 1
            if sessions[sid] >= 10:
                await sm.release(sid)
                del sessions[sid]
                sessions[f"T{step}-{sid}"] = 0
        clock.advance(60)

    final = {i: inv.get(i).effective("pasgo")[1] for i in truth}
    by_kind = {
        k: Counter(str(final[i]) for i in truth if truth[i] == k)
        for k in ("banned", "throttled", "clean")
    }
    banned_used = [i for i in truth if truth[i] == "banned" and blocked_before_q[i]]
    tot = lambda c: sum(c.values()) or 1  # noqa: E731
    return {
        "seed": seed,
        "banned_ips_quarantined": f"{by_kind['banned']['quarantine']}/20",
        "banned_ips_ever_leased": len(banned_used),
        "403s_per_banned_ip_before_quarantine": dict(
            Counter(blocked_before_q[i] for i in banned_used)
        ),
        "clean_ips_wrongly_quarantined": by_kind["clean"]["quarantine"],
        "clean_ips_in_warning": by_kind["clean"]["warning"],
        "throttled_final_pools": dict(by_kind["throttled"]),
        "block_rate_first_30_steps": round(
            signals_by_phase["first_30"][Signal.BLOCK] / tot(signals_by_phase["first_30"]), 4
        ),
        "block_rate_last_30_steps": round(
            signals_by_phase["last_30"][Signal.BLOCK] / tot(signals_by_phase["last_30"]), 4
        ),
        "rate_limit_rate_first_30": round(
            signals_by_phase["first_30"][Signal.RATE_LIMIT] / tot(signals_by_phase["first_30"]), 4
        ),
        "rate_limit_rate_last_30": round(
            signals_by_phase["last_30"][Signal.RATE_LIMIT] / tot(signals_by_phase["last_30"]), 4
        ),
        "requests_by_truth": dict(served),
        "acquires": acquires,
        "sticky_ratio": round(sticky / acquires, 4),
        "failovers": failovers,
        "no_ip": no_ip,
    }


# --- 5. real processes sharing the JSON inventory -------------------------------------------
WORKER = r"""
import asyncio, json, sys, time, logging
logging.disable(logging.CRITICAL)
from pathlib import Path
from siteguard_ip_pool import *
d, wid, n, mode = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4]
async def main():
    sm = SessionManager(IpInventory(backend=JsonFileBackend(d / "ips.json")),
                        store=JsonFileSessionStore(d / "ips.sessions.json"))
    lat, got = [], {}
    async def one(i):
        t = time.perf_counter_ns()
        if mode == "acquire":
            lease = await sm.acquire(f"{wid}-{i}", Criteria())
            got[f"{wid}-{i}"] = lease and lease.ip_id
        else:
            await sm.report_ip("IP000", Signal.GOOD)
        lat.append(time.perf_counter_ns() - t)
    await asyncio.gather(*(one(i) for i in range(n)))
    print(json.dumps({"lat": lat, "got": got}))
asyncio.run(main())
"""


def finish(p) -> str:
    """Output of a worker; a crashed worker fails the benchmark instead of hiding."""
    out = p.communicate()[0]
    if p.returncode:
        raise RuntimeError(f"worker exit {p.returncode}")
    return out


async def bench_multiprocess() -> dict:
    res = {}
    for workers, per, ips in ((4, 25, 100), (4, 30, 100), (8, 25, 200)):
        d = Path(tempfile.mkdtemp())
        await IpInventory(
            [ip(f"IP{i:03d}", 95) for i in range(ips)], backend=JsonFileBackend(d / "ips.json")
        ).flush()
        script = d / "w.py"
        script.write_text(WORKER, encoding="utf-8")
        t0 = time.perf_counter()
        procs = [
            subprocess.Popen(
                [sys.executable, str(script), str(d), f"W{w}", str(per), "acquire"],
                stdout=subprocess.PIPE,
                text=True,
            )
            for w in range(workers)
        ]
        outs = [json.loads(finish(p)) for p in procs]
        wall = time.perf_counter() - t0
        got = {k: v for o in outs for k, v in o["got"].items()}
        lat = [x for o in outs for x in o["lat"]]
        assigned = [v for v in got.values() if v]
        mapping = json.loads((d / "ips.sessions.json").read_text())
        res[f"{workers}proc_x{per}_on_{ips}ips"] = {
            "sessions_requested": workers * per,
            "assigned": len(assigned),
            "refused_no_ip": sum(1 for v in got.values() if not v),
            "expected_assigned": min(workers * per, ips),
            "duplicate_ip_assignments": len(assigned) - len(set(assigned)),
            "mapping_file_entries": len(mapping),
            "mapping_matches_leases": all(mapping.get(k) == v for k, v in got.items() if v),
            "acquire_ms_incl_lock_wait": dist_ms(lat),
            "wall_s_incl_python_startup": round(wall, 2),
            "lock_left_behind": (d / "ips.json.lock").exists(),
        }
    # lost-update check: 4 processes x 50 GOOD on the same IP
    d = Path(tempfile.mkdtemp())
    await IpInventory([ip("IP000", 50.0)], backend=JsonFileBackend(d / "ips.json")).flush()
    script = d / "w.py"
    script.write_text(WORKER, encoding="utf-8")
    procs = [
        subprocess.Popen(
            [sys.executable, str(script), str(d), f"W{w}", "50", "report"],
            stdout=subprocess.PIPE,
            text=True,
        )
        for w in range(4)
    ]
    for p in procs:
        finish(p)
    inv = IpInventory(backend=JsonFileBackend(d / "ips.json"))
    await inv.reload()
    rec = inv.get("IP000")
    res["lost_updates_4proc_x50_GOOD"] = {
        "expected_good": 200,
        "stored_good": rec.good,
        "expected_score": 100.0,
        "stored_score": rec.score,
        "lost": 200 - rec.good,
    }
    return res


# --- 6. health check through real local proxies ----------------------------------------------
async def bench_health() -> dict:
    from infra import Proxy, Site

    site = Site()
    await site.start()
    proxies = [Proxy(site) for _ in range(8)]
    for p in proxies:
        await p.start()
    for i, p in enumerate(proxies):  # proxies 6 and 7 share one exit address
        site.exits[str(p.port)] = "203.0.113.67" if i in (6, 7) else f"203.0.113.{i + 1}"
    dead_ports = []
    for _ in range(2):  # two ports with nothing listening
        s = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        dead_ports.append(s.sockets[0].getsockname()[1])
        s.close()
        await s.wait_closed()
    recs = [ip(f"OK{i}", 95, proxy_url=f"http://127.0.0.1:{p.port}") for i, p in enumerate(proxies)]
    recs += [
        ip(f"DEAD{i}", 95, proxy_url=f"http://127.0.0.1:{port}")
        for i, port in enumerate(dead_ports)
    ]
    sm = SessionManager(IpInventory(recs, clock=FakeClock()))

    async def probe(proxy_url: str, url: str, timeout: float) -> str:  # real httpx, no env proxy
        return await httpx_probe(proxy_url, url, timeout)

    checker = ProxyHealthChecker(sm, url="http://echo.test/ip", timeout=3, probe=probe)
    rounds, durations, reports = 0, [], []
    while rounds < 10:
        rounds += 1
        t = time.perf_counter()
        rep = await checker.run_once()
        durations.append(time.perf_counter() - t)
        reports.append(rep)
        if all(sm.inventory.get(f"DEAD{i}").status == Pool.QUARANTINE for i in range(2)):
            break
    alive = [f"OK{i}" for i in range(8)]
    out = {
        "proxies": {"alive": 8, "dead": 2},
        "rounds_until_dead_quarantined": rounds,
        "dead_score_trail": [round(100 - 0, 1)],
        "false_failures_on_alive": sum(1 for r in reports for i in alive if i in r.failed),
        "dead_detected_every_round": all({"DEAD0", "DEAD1"} <= set(r.failed) for r in reports),
        "shared_exit_found": reports[-1].shared_exit,
        "exit_addresses_correct": all(
            sm.inventory.get(f"OK{i}").address == site.exits[str(proxies[i].port)] for i in range(8)
        ),
        "round_seconds": [round(x, 3) for x in durations],
        "alive_pools": dict(Counter(str(sm.inventory.get(i).status) for i in alive)),
        "dead_final": {
            i: (round(sm.inventory.get(i).score, 1), str(sm.inventory.get(i).status))
            for i in ("DEAD0", "DEAD1")
        },
        "acquire_after_check_skips_dead": True,
    }
    del out["dead_score_trail"]
    picks = set()
    for k in range(8):
        lease = await sm.acquire(f"H{k}", Criteria())
        picks.add(lease and lease.ip_id)
    out["acquire_after_check_skips_dead"] = not ({"DEAD0", "DEAD1"} & picks)
    out["ninth_session_refused"] = await sm.acquire("H9", Criteria()) is None
    for p in proxies:
        p.close()
    site.close()
    return out


async def main() -> None:
    results = {
        "env": {
            "python": sys.version.split()[0],
            "platform": sys.platform,
            "cpu_threads": __import__("os").cpu_count(),
        }
    }
    results["1_transitions"] = bench_transitions()
    results["2_healing"] = await bench_healing()
    results["3_perf"] = await bench_perf()
    results["4_simulation"] = [await simulate(s, steps=200) for s in (1, 2, 3)]
    results["5_multiprocess"] = await bench_multiprocess()
    results["6_health"] = await bench_health()
    (OUT / "core.json").write_text(json.dumps(results, indent=1, default=str), encoding="utf-8")
    print(json.dumps(results, indent=1, default=str))


if __name__ == "__main__":
    asyncio.run(main())
