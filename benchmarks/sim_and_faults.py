"""Pool on/off simulation, rollback, change detection, hard detection cases."""

import asyncio
import json
import statistics as st
import tempfile
from pathlib import Path

import bench_core as b

from siteguard_ip_pool import *
from siteguard_ip_pool.reputation import ReputationEngine as RE


async def exc():
    d = Path(tempfile.mkdtemp())
    inv = IpInventory([b.ip("A", 100)], backend=JsonFileBackend(d / "i.json"))
    await inv.flush()
    try:
        async with inv.transaction():
            inv.get("A").score = 1
            raise RuntimeError
    except RuntimeError:
        pass
    async with inv.transaction():
        pass
    print("rollback after exception: score =", inv.get("A").score, "(expected 100)")


async def tick():
    d = Path(tempfile.mkdtemp())
    p = d / "i.json"
    be = JsonFileBackend(p)
    col = 0
    N = 2000
    prev = None
    for i in range(N):
        await be.save([{"ip_id": "A", "n": 10000 + i}])
        v = be.version()
        v = (await v) if asyncio.iscoroutine(v) else v
        col += v == prev
        prev = v
    print(f"version collisions, same-size consecutive saves: {col}/{N}")


async def sim():
    rows = []
    orig = RE.apply
    for seed in range(11, 21):
        for mode in ("on", "off"):
            RE.apply = orig if mode == "on" else (lambda self, *a, **k: None)
            r = await b.simulate(seed, steps=100)
            q = r["requests_by_truth"]
            tot = sum(q.values())
            rows.append(
                (
                    seed,
                    mode,
                    q.get("banned", 0) / tot,
                    q.get("throttled", 0) / tot,
                    r["clean_ips_wrongly_quarantined"],
                    r["rate_limit_rate_first_30"],
                    r["rate_limit_rate_last_30"],
                    r["block_rate_first_30_steps"],
                    r["block_rate_last_30_steps"],
                )
            )
    RE.apply = orig
    json.dump(rows, open(Path(__file__).parent / "results" / "sim_ab.json", "w"))
    for m in ("on", "off"):
        x = [r for r in rows if r[1] == m]
        for n, i in (
            ("403 share", 2),
            ("throttled-IP share", 3),
            ("clean quarantined", 4),
            ("429 first30", 5),
            ("429 last30", 6),
            ("403 first30", 7),
            ("403 last30", 8),
        ):
            v = [r[i] for r in x]
            print(m, n, f"mean {st.mean(v):.4f} min {min(v):.4f} max {max(v):.4f}")


async def hold():
    from siteguard_ip_pool import classify_response as c

    h = ("s.test",)
    for n, args, want in [
        ("403 doc", ("http://s.test/", 403, "Document", {}, h), "BLOCK"),
        ("captcha page HTTP 200", ("http://s.test/", 200, "Document", {}, h), "SUSPICIOUS"),
        ("block page HTTP 200", ("http://s.test/", 200, "Document", {}, h), "BLOCK"),
        ("503 challenge no cf header", ("http://s.test/", 503, "Document", {}, h), "SUSPICIOUS"),
        ("API 403 ban", ("http://s.test/a", 403, "XHR", {}, h), "BLOCK"),
        (
            "503 cf-mitigated",
            ("http://s.test/", 503, "Document", {"cf-mitigated": "challenge"}, h),
            "SUSPICIOUS",
        ),
    ]:
        print("holdout", n, "want", want, "got", c(*args))
    print(
        "holdout same-site booking iframe really blocked 403 want BLOCK got",
        c("http://s.test/f", 403, "Document", {}, h, top_level=False),
    )


async def main():
    await exc()
    await tick()
    await hold()
    await sim()


asyncio.run(main())
