"""Multi-process stress; every worker exit code counts. argv: rounds"""

import asyncio
import collections
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import bench_core as b

from siteguard_ip_pool import *


async def main():
    res = {}
    for mode, workers in (("acquire", 4), ("acquire", 8), ("report", 4), ("report", 8)):
        tot = bad = dup = lost = left = mism = 0
        errs = collections.Counter()
        for _ in range(int(sys.argv[1])):
            d = Path(tempfile.mkdtemp())
            n = 100 if mode == "acquire" else 1
            await IpInventory(
                [b.ip(f"IP{i:03d}", 95 if n > 1 else 50) for i in range(n)],
                backend=JsonFileBackend(d / "ips.json"),
            ).flush()
            (d / "w.py").write_text(b.WORKER, encoding="utf-8")
            per = 80 // workers
            ps = [
                subprocess.Popen(
                    [sys.executable, str(d / "w.py"), str(d), f"W{w}", str(per), mode],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for w in range(workers)
            ]
            got = {}
            # drain concurrently: communicate() one by one is fine, outputs are small
            for p in ps:
                o, e = p.communicate()
                tot += 1
                if p.returncode:
                    bad += 1
                    errs[e.strip().splitlines()[-1].split(": '")[0][:60]] += 1
                else:
                    got.update(json.loads(o)["got"])
            left += (d / "ips.json.lock").exists()
            if mode == "acquire":
                v = [x for x in got.values() if x]
                dup += len(v) - len(set(v))
                m = json.loads((d / "ips.sessions.json").read_text())
                mism += sum(m.get(k) != x for k, x in got.items())
            else:
                inv = IpInventory(backend=JsonFileBackend(d / "ips.json"))
                await inv.reload()
                lost += per * workers - inv.get("IP000").good
        res[f"{mode}_{workers}p"] = dict(
            workers=tot,
            crashed=bad,
            errors=dict(errs),
            dup=dup,
            map_mismatch=mism,
            lost_updates=lost,
            locks_left=left,
        )
    print(json.dumps(res))


asyncio.run(main())
