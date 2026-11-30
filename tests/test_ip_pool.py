"""SiteGuard IP pool: inventory, reputation, pools, sticky sessions, failover.
"""

from __future__ import annotations

import asyncio
import base64
import os
from pathlib import Path
from typing import Any

import pytest

from siteguard_ip_pool import (
    BanDetector,
    ChromiumProxyRouter,
    Criteria,
    ExitInfo,
    IpAllocator,
    IpInventory,
    IpPoolSettings,
    IpRecord,
    IpType,
    JsonFileBackend,
    JsonFileSessionStore,
    NetworkMonitor,
    Pool,
    ProxyHealthChecker,
    RedisSessionStore,
    ReputationEngine,
    SessionManager,
    Signal,
    build_ip_pool,
    classify_response,
)
from siteguard_ip_pool.clock import FakeClock
from siteguard_ip_pool.codes import FailureCode
from siteguard_ip_pool.health import parse_exit
from siteguard_ip_pool.pages import classify_page

VN_RES = Criteria(country="VN", ip_types=(IpType.RESIDENTIAL,), min_score=90)


def _ip(ip_id: str, score: float = 100, **kw: Any) -> IpRecord:
    kw.setdefault("country", "VN")
    kw.setdefault("asn", "Viettel")
    return IpRecord(ip_id=ip_id, proxy_url=f"http://127.0.0.1:81{ip_id[-2:]}", score=score, **kw)


def _pool(*ips: IpRecord, clock: FakeClock | None = None) -> SessionManager:
    return SessionManager(IpInventory(ips, clock=clock or FakeClock()))


# --- Kịch bản 1: khởi tạo ----------------------------------------------------


async def test_1_initial_inventory_all_active_and_persisted(tmp_path: Path) -> None:
    kinds = [IpType.RESIDENTIAL] * 500 + [IpType.MOBILE] * 200 + [IpType.DATACENTER] * 300
    records = [_ip(f"IP{i + 1:04d}", ip_type=t) for i, t in enumerate(kinds)]
    path = tmp_path / "ips.json"
    inv = IpInventory(records, backend=JsonFileBackend(path))
    await inv.flush()
    assert inv.counts() == {"active": 1000, "warning": 0, "quarantine": 0, "disabled": 0,
                            "total": 1000}
    again = IpInventory(backend=JsonFileBackend(path))
    await again.reload()
    first = again.get("IP0001")
    assert first is not None and len(again) == 1000
    assert (first.country, first.asn, first.ip_type, first.score, first.status) == (
        "VN", "Viettel", IpType.RESIDENTIAL, 100, Pool.ACTIVE
    )
    assert IpRecord.from_dict({"ip_id": "x", "proxy_url": "p", "type": "Mobile"}).ip_type == (
        IpType.MOBILE
    )


# --- Kịch bản 2 + 8: cấp IP đầu tiên, lọc quốc gia / loại ------------------------


async def test_2_and_8_first_lease_filters_country_type_score() -> None:
    sm = _pool(
        _ip("IP01", 98), _ip("IP02", 95), _ip("IP03", 91), _ip("IP04", 89),
        _ip("IP05", 99, country="US"), _ip("IP06", 100, country="SG"),
        _ip("IP07", 100, ip_type=IpType.DATACENTER),
    )
    lease = await sm.acquire("Session_A", VN_RES)
    assert lease is not None and lease.ip_id == "IP01" and not lease.sticky
    assert await sm.store.get("Session_A") == "IP01"
    # the next session gets the next best one (1 session per IP)
    second = await sm.acquire("Session_B", VN_RES)
    assert second is not None and second.ip_id == "IP02"


# --- Kịch bản 3: sticky ----------------------------------------------------------


async def test_3_sticky_session_keeps_ip_for_every_step() -> None:
    sm = _pool(_ip("IP01", 98), _ip("IP02", 97))
    ips = []
    for _step in ("login", "search", "view product", "checkout"):
        lease = await sm.acquire("Session_A", VN_RES)
        assert lease is not None
        ips.append(lease.ip_id)
    assert ips == ["IP01"] * 4 and lease.sticky


# --- Kịch bản 4: chấm điểm ---------------------------------------------------------


def test_4_score_follows_usage() -> None:
    inv = IpInventory([_ip("IP01")])
    rep = ReputationEngine(inv)
    change = rep.apply_batch("IP01", {Signal.GOOD: 499, Signal.TIMEOUT: 1})
    assert change is not None and change["score_after"] == 99
    change = rep.apply_batch("IP01", {Signal.GOOD: 198, Signal.RATE_LIMIT: 2})
    assert change is not None and change["score_after"] < 99
    assert change["pool_after"] == Pool.ACTIVE


# --- Kịch bản 5 + 6: rate limit → Warning, block → Quarantine -----------------


async def test_5_rate_limits_move_ip_to_warning_then_6_blocks_to_quarantine() -> None:
    sm = _pool(_ip("IP01", 92))
    assert await sm.acquire("Session_A", Criteria(country="VN"))
    scores = []
    for _ in range(3):
        change = await sm.report("Session_A", BanDetector.classify(429))
        assert change is not None
        scores.append(change["score_after"])
    assert scores == sorted(scores, reverse=True) and scores[0] < 92  # each 429 costs more
    assert change["pool_after"] == Pool.WARNING

    for _ in range(3):
        change = await sm.report("Session_A", BanDetector.classify(403))
        assert change is not None
        if change["pool_after"] == Pool.QUARANTINE:
            break
    assert change["pool_after"] == Pool.QUARANTINE and change["failover_next"]
    # never handed to a new session
    assert await sm.acquire("Session_B", Criteria(country="VN")) is None


# --- Kịch bản 7: failover ---------------------------------------------------------


async def test_7_failover_moves_session_to_best_replacement() -> None:
    sm = _pool(_ip("IP01", 99), _ip("IP08", 97), _ip("IP09", 93))
    assert (await sm.acquire("Session_A", VN_RES)).ip_id == "IP01"  # type: ignore[union-attr]
    for code in (429, 429, 403, 403):
        await sm.report("Session_A", BanDetector.classify(code))
    ip01 = sm.inventory.get("IP01")
    assert ip01 is not None and ip01.status == Pool.QUARANTINE
    lease = await sm.acquire("Session_A", VN_RES)
    assert lease is not None and lease.ip_id == "IP08" and lease.failover_from == "IP01"
    assert await sm.store.get("Session_A") == "IP08"


# --- Kịch bản 9: ASN ---------------------------------------------------------------


async def test_9_reliable_asn_ranks_first_cloud_asn_sinks() -> None:
    inv = IpInventory(
        [_ip("IP11", 90, asn="AWS"), _ip("IP12", 86, asn="VNPT"), _ip("IP13", 85, asn="Viettel"),
         _ip("IP21", 100, asn="AWS"), _ip("IP22", 100, asn="VNPT"), _ip("IP23", 100, asn="Viettel")]
    )
    rep = ReputationEngine(inv)
    for ip_id, good, bad in (("IP21", 62, 38), ("IP22", 95, 5), ("IP23", 97, 3)):
        ip = inv.get(ip_id)
        assert ip is not None
        ip.good, ip.bad = good, bad
    for ip_id in ("IP21", "IP22", "IP23"):
        inv.disable(ip_id)  # only feed the ASN statistics
    sm = SessionManager(inv, reputation=rep)
    order = [(await sm.acquire(s, Criteria(country="VN"))).ip_id  # type: ignore[union-attr]
             for s in ("A", "B", "C")]
    assert order == ["IP12", "IP13", "IP11"]  # 86+10, 85+10, 90-15
    ip11 = inv.get("IP11")
    assert ip11 is not None and rep.asn_adjustment(ip11) == -15
    assert rep.summary()["asn"]["viettel"]["success_rate"] == 0.97  # type: ignore[index]


# --- Kịch bản 10: Warning chỉ khi thiếu, Quarantine không cấp, phục hồi -------------


async def test_10_warning_only_when_short_quarantine_never_then_probation() -> None:
    clock = FakeClock()
    sm = _pool(_ip("IP01", 95), _ip("IP02", 70), _ip("IP03", 30), clock=clock)
    assert sm.inventory.counts()["warning"] == 1 and sm.inventory.counts()["quarantine"] == 1
    first = await sm.acquire("S1", VN_RES)
    second = await sm.acquire("S2", VN_RES)
    assert first is not None and first.ip_id == "IP01" and not first.fallback
    assert second is not None and second.ip_id == "IP02" and second.fallback
    assert await sm.acquire("S3", VN_RES) is None  # IP03 is in quarantine

    clock.advance(24 * 3600 + 1)  # rested → back on probation in Warning
    for session in ("S1", "S2"):  # still in use, not abandoned
        await sm.acquire(session, VN_RES)
    third = await sm.acquire("S3", VN_RES)
    assert third is not None and third.ip_id == "IP03" and third.pool == Pool.WARNING


def test_ban_detector_signals() -> None:
    assert BanDetector.classify(200) == Signal.GOOD
    assert BanDetector.classify(403) == Signal.BLOCK
    assert BanDetector.classify(429) == Signal.RATE_LIMIT
    assert BanDetector.classify(200, captcha=True) == Signal.SUSPICIOUS
    assert BanDetector.classify(200, '<div class="g-recaptcha">') == Signal.SUSPICIOUS
    assert BanDetector.from_outcome(None) == Signal.GOOD
    assert BanDetector.from_outcome(FailureCode.SITE_BLOCKED) == Signal.BLOCK
    assert BanDetector.from_outcome(FailureCode.SLOT_UNAVAILABLE) == Signal.GOOD
    assert BanDetector.from_outcome(FailureCode.LLM_UNAVAILABLE) is None  # not the IP's fault
    assert BanDetector.from_outcome(
        FailureCode.BROWSER_USE_ERROR, "net::ERR_PROXY_CONNECTION_FAILED"
    ) == Signal.PROXY_ERROR


async def test_redis_store_uses_one_hash() -> None:
    class FakeRedis:
        def __init__(self) -> None:
            self.h: dict[str, dict[str, str]] = {}

        async def hget(self, k: str, f: str) -> str | None:
            return self.h.get(k, {}).get(f)

        async def hset(self, k: str, f: str, v: str) -> None:
            self.h.setdefault(k, {})[f] = v

        async def hdel(self, k: str, f: str) -> None:
            self.h.get(k, {}).pop(f, None)

        async def hgetall(self, k: str) -> dict[str, str]:
            return dict(self.h.get(k, {}))

    fake = FakeRedis()
    sm = SessionManager(IpInventory([_ip("IP01")]), store=RedisSessionStore("", client=fake))
    assert (await sm.acquire("Session_A")) is not None
    assert fake.h == {"bc:ip_sessions": {"Session_A": "IP01"}}
    await sm.release("Session_A")
    assert fake.h["bc:ip_sessions"] == {}


def test_pool_off_without_inventory_path(tmp_path: Path) -> None:
    assert build_ip_pool(IpPoolSettings(inventory_path=None)) is None
    built = build_ip_pool(
        IpPoolSettings(inventory_path=tmp_path / "none.json", router="static",
                       health_interval_seconds=0)
    )
    assert built is not None and len(built.sessions.inventory) == 0
    assert isinstance(built.sessions.store, JsonFileSessionStore) and built.health is None


# --- GuardedBrowserControl wiring -----------------------------------------------------











def test_escalation_is_capped_at_twice_the_base_penalty() -> None:
    inv = IpInventory([_ip("IP01", 100)])
    rep = ReputationEngine(inv)
    drops = []
    for signal in (Signal.RATE_LIMIT,) * 3 + (Signal.SUSPICIOUS, Signal.BLOCK, Signal.BLOCK):
        change = rep.apply("IP01", signal)
        assert change is not None
        drops.append(round(float(change["score_before"]) - float(change["score_after"]), 1))
    # 429: 7, 10.5, 14 · CAPTCHA: 5x2 · 403 after a long streak: 15x2 (not 15x3.5), floor 0
    assert drops == [7.0, 10.5, 14.0, 10.0, 30.0, 28.5]


# --- điểm yếu 1: điểm theo (IP, site) -------------------------------------------


async def test_block_on_one_site_does_not_ban_the_ip_elsewhere() -> None:
    sm = _pool(_ip("IP01", 99), _ip("IP02", 90))
    for _ in range(3):
        await sm.report_ip("IP01", Signal.BLOCK, site="pasgo")
    ip01 = sm.inventory.get("IP01")
    assert ip01 is not None and ip01.effective("pasgo")[1] == Pool.QUARANTINE
    pasgo = await sm.acquire("S1", Criteria(country="VN"), site="pasgo")
    other = await sm.acquire("S2", Criteria(country="VN"), site="tablecheck")
    assert pasgo is not None and pasgo.ip_id == "IP02"
    assert other is not None and other.ip_id == "IP01"  # IP02 busy; IP01 fine elsewhere
    # a dead proxy, though, is dead for every site
    for _ in range(3):
        await sm.report_ip("IP02", Signal.PROXY_ERROR, site="pasgo")
    ip02 = sm.inventory.get("IP02")
    assert ip02 is not None and ip02.status == Pool.QUARANTINE


# --- điểm yếu 2: hồi điểm theo thời gian -------------------------------------------


async def test_scores_heal_with_idle_time_but_not_inside_quarantine() -> None:
    clock = FakeClock()
    sm = _pool(_ip("IP01", 70), _ip("IP02", 30), clock=clock)
    clock.advance(6 * 3600)  # 2 points / hour
    async with sm.inventory.transaction():
        ip01, ip02 = sm.inventory.get("IP01"), sm.inventory.get("IP02")
    assert ip01 is not None and ip01.score == 82 and ip01.status == Pool.ACTIVE
    assert ip02 is not None and ip02.score == 30 and ip02.status == Pool.QUARANTINE
    clock.advance(18 * 3600 + 1)  # rested 24 h → probation
    async with sm.inventory.transaction():
        pass
    assert ip02.score == 60 and ip02.status == Pool.WARNING


# --- điểm yếu 3: tín hiệu từng request qua CDP ---------------------------------------


def test_classify_response_counts_only_clear_site_evidence() -> None:
    hosts = ("pasgo.vn", "*.pasgo.vn")

    def sig(url: str, status: int, kind: str = "Document", **headers: str) -> Signal | None:
        return classify_response(url, status, kind, headers, hosts)

    assert sig("https://pasgo.vn/", 200) == Signal.GOOD
    assert sig("https://m.pasgo.vn/x", 403) == Signal.BLOCK
    assert sig("https://pasgo.vn/", 429) == Signal.RATE_LIMIT
    assert sig("https://api.pasgo.vn/s", 429, "XHR") == Signal.RATE_LIMIT
    assert sig("https://pasgo.vn/", 403, **{"CF-Mitigated": "challenge"}) == Signal.SUSPICIOUS
    assert sig("https://api.pasgo.vn/me", 403, "XHR") is None  # API 403 = auth, not a ban
    assert sig("https://www.google.com/recaptcha/api2/bframe", 200) is None  # widget
    assert sig("https://evilpasgo.vn/", 403) is None


async def test_monitor_attaches_to_pages_and_reports_live() -> None:
    sent: list[dict[str, Any]] = []
    got: list[tuple[Signal, str]] = []

    async def on_signal(signal: Signal, url: str) -> None:
        got.append((signal, url))

    mon = NetworkMonitor("http://127.0.0.1:1", watch_hosts=("pasgo.vn",), on_signal=on_signal)

    async def fake_send(method: str, session_id: str | None = None, **params: Any) -> None:
        sent.append({"method": method, "sessionId": session_id, **params})

    mon._send = fake_send  # type: ignore[method-assign]
    page = {"targetInfo": {"targetId": "T1", "type": "page"}}
    worker = {"targetInfo": {"targetId": "W1", "type": "service_worker"}}
    await mon._handle({"method": "Target.targetCreated", "params": page})
    await mon._handle({"method": "Target.targetCreated", "params": worker})
    await mon._handle({"method": "Target.attachedToTarget", "params": {"sessionId": "S1"}})
    response = {"type": "Document", "response": {"url": "https://pasgo.vn/a", "status": 403}}
    await mon._handle({"method": "Network.responseReceived", "sessionId": "S1",
                       "params": response})
    assert [m["method"] for m in sent] == [
        "Target.attachToTarget", "Network.enable", "Runtime.runIfWaitingForDebugger"
    ]
    assert got == [(Signal.BLOCK, "https://pasgo.vn/a")] and mon.counts[Signal.BLOCK] == 1




# --- điểm yếu 4: kiểm tra sức khỏe proxy ---------------------------------------------


async def test_health_check_sinks_dead_proxies_and_flags_shared_exits() -> None:
    sm = _pool(_ip("IP01"), _ip("IP02"), _ip("IP03"))

    async def probe(proxy_url: str, url: str, timeout: float) -> str:
        if proxy_url.endswith("8103"):
            raise ConnectionError("ERR_PROXY_CONNECTION_FAILED")
        return "203.0.113.1"  # IP01 and IP02 exit through the same address

    checker = ProxyHealthChecker(sm, probe=probe)
    for _ in range(3):
        report = await checker.run_once()
    assert set(report.failed) == {"IP03"}
    assert report.shared_exit == {"203.0.113.1": ["IP01", "IP02"]}
    ip03 = sm.inventory.get("IP03")
    assert ip03 is not None and ip03.status == Pool.QUARANTINE and ip03.health_failures == 3
    assert await sm.acquire("S1", Criteria(country="VN")) is not None


# --- điểm yếu 5: nhiều tiến trình dùng chung inventory ---------------------------------


async def test_two_workers_share_inventory_and_session_map(tmp_path: Path) -> None:
    path = tmp_path / "ips.json"
    await IpInventory([_ip("IP01", 99), _ip("IP02", 95)], backend=JsonFileBackend(path)).flush()

    def worker() -> SessionManager:  # what each process builds from the same files
        inv = IpInventory(backend=JsonFileBackend(path))
        return SessionManager(inv, store=JsonFileSessionStore(tmp_path / "ips.sessions.json"))

    w1, w2 = worker(), worker()
    a, b = await asyncio.gather(w1.acquire("S_A", Criteria()), w2.acquire("S_B", Criteria()))
    assert a is not None and b is not None and {a.ip_id, b.ip_id} == {"IP01", "IP02"}
    # a score change made by worker 1 is what worker 2 decides on next
    for _ in range(4):
        await w1.report_ip("IP01", Signal.BLOCK)
    await w2.inventory.reload()
    ip01 = w2.inventory.get("IP01")
    assert ip01 is not None and ip01.status == Pool.QUARANTINE
    assert not (tmp_path / "ips.json.lock").exists()  # lock always released


async def test_monitor_scores_only_the_top_level_document() -> None:
    got: list[Signal] = []

    async def on_signal(signal: Signal, url: str) -> None:
        got.append(signal)

    mon = NetworkMonitor("http://127.0.0.1:1", watch_hosts=("pasgo.vn",), on_signal=on_signal)

    async def fake_send(method: str, session_id: str | None = None, **params: Any) -> None:
        return None

    mon._send = fake_send  # type: ignore[method-assign]
    for sid, tid, kind in (("S1", "T1", "page"), ("S2", "F9", "iframe")):
        info = {"targetId": tid, "type": kind}
        await mon._handle({"method": "Target.attachedToTarget",
                           "params": {"sessionId": sid, "targetInfo": info}})

    def doc(sid: str, frame: str, status: int, kind: str = "Document") -> dict[str, Any]:
        return {"method": "Network.responseReceived", "sessionId": sid,
                "params": {"type": kind, "frameId": frame,
                           "response": {"url": "https://pasgo.vn/x", "status": status}}}

    await mon._handle(doc("S1", "T1", 200))  # main frame → GOOD
    await mon._handle(doc("S1", "child", 403))  # same-process iframe → ignored
    await mon._handle(doc("S2", "F9", 403))  # out-of-process iframe → ignored
    await mon._handle(doc("S2", "F9", 429, "XHR"))  # an API 429 still counts
    assert got == [Signal.GOOD, Signal.RATE_LIMIT]


# --- kho file: hoàn tác, phát hiện thay đổi, khóa trên Windows -------------------------


async def test_failed_transaction_is_rolled_back(tmp_path: Path) -> None:
    inv = IpInventory([_ip("IP01", 99)], backend=JsonFileBackend(tmp_path / "i.json"))
    await inv.flush()
    with pytest.raises(RuntimeError):
        async with inv.transaction():
            inv._ips["IP01"].score = 1
            raise RuntimeError("boom")
    async with inv.transaction():
        pass
    ip01 = inv.get("IP01")
    assert ip01 is not None and ip01.score == pytest.approx(99, abs=0.01)


async def test_failed_save_is_rolled_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = JsonFileBackend(tmp_path / "i.json")
    inv = IpInventory([_ip("IP01", 99)], backend=backend)
    await inv.flush()

    async def broken(records: list[dict[str, Any]]) -> None:
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(backend, "save", broken)
        with pytest.raises(OSError, match="disk full"):
            async with inv.transaction():
                inv._ips["IP01"].score = 1
    async with inv.transaction():
        pass
    ip01 = inv.get("IP01")
    assert ip01 is not None and ip01.score == pytest.approx(99, abs=0.01)


async def test_change_with_same_mtime_and_size_is_seen(tmp_path: Path) -> None:
    path = tmp_path / "i.json"
    inv = IpInventory([_ip("IP01", 98)], backend=JsonFileBackend(path))
    await inv.flush()
    st = path.stat()
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace('"score":98', '"score":97'), encoding="utf-8")
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert path.stat().st_size == st.st_size and path.read_text(encoding="utf-8") != text
    await inv.reload()
    ip01 = inv.get("IP01")
    assert ip01 is not None and ip01.score == 97


async def test_lock_retries_when_windows_denies_access(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = JsonFileBackend(tmp_path / "i.json")
    real_open, denied = os.open, [0]

    def flaky(path: Any, *a: Any, **kw: Any) -> int:
        if str(path).endswith(".lock") and denied[0] < 3:
            denied[0] += 1
            raise PermissionError(13, "delete pending")
        return real_open(path, *a, **kw)

    monkeypatch.setattr(os, "open", flaky)
    async with backend.lock():
        assert backend.lock_path.exists()
    assert denied[0] == 3 and not backend.lock_path.exists()


async def test_lock_release_retries_unlink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = JsonFileBackend(tmp_path / "i.json")
    real, denied = Path.unlink, [0]

    def flaky(self: Path, missing_ok: bool = False) -> None:
        if denied[0] < 2:
            denied[0] += 1
            raise PermissionError(13, "in use")
        real(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", flaky)
    async with backend.lock():
        pass
    assert not backend.lock_path.exists()


async def test_lock_that_stays_denied_reports_the_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    backend = JsonFileBackend(tmp_path / "i.json", lock_timeout=0.05)

    def deny(*a: Any, **kw: Any) -> int:
        raise PermissionError(13, "read-only directory")

    monkeypatch.setattr(os, "open", deny)
    with pytest.raises(PermissionError):
        async with backend.lock():
            pass


async def test_router_waits_while_chrome_is_writing_its_port_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    marker = tmp_path / "DevToolsActivePort"
    marker.write_text("9333\n/devtools/x", encoding="utf-8")
    real, denied = Path.read_text, [0]

    def flaky(self: Path, *a: Any, **kw: Any) -> str:
        if denied[0] < 2:
            denied[0] += 1
            raise PermissionError(13, "in use")
        return real(self, *a, **kw)

    class Proc:
        returncode = None

        def poll(self) -> None:
            return None

    monkeypatch.setattr(Path, "read_text", flaky)
    assert await ChromiumProxyRouter()._wait_port(marker, Proc()) == 9333  # type: ignore[arg-type]


# --- trang chặn / CAPTCHA trả HTTP 200 ---------------------------------------------------


def test_classify_page_needs_a_thin_page_without_fields() -> None:
    long = "<p>" + "nội dung nhà hàng " * 100 + "</p>"
    assert classify_page("<title>Access Denied</title><h1>Access Denied</h1>") == Signal.BLOCK
    assert classify_page("<p>IP của bạn đã bị chặn.</p>") == Signal.BLOCK
    assert classify_page("<h1>Too Many Requests</h1>") == Signal.RATE_LIMIT
    assert classify_page("<title>Just a moment...</title>") == Signal.SUSPICIOUS
    assert classify_page("<form><div class='g-recaptcha'></div></form>") == Signal.SUSPICIOUS
    assert classify_page("<h1>Access denied</h1>" + long) is None  # an article
    assert classify_page("<input name='phone'><div class='g-recaptcha'></div>") is None
    assert classify_page("<div id=app></div><div class='g-recaptcha' data-size=invisible>") is None
    assert classify_page("<script>var m='access denied'</script><div id=root></div>") is None
    assert classify_page("") is None


async def test_monitor_judges_the_content_of_200_documents() -> None:
    got: list[Signal] = []
    calls: list[int] = []

    async def on_signal(signal: Signal, url: str) -> None:
        got.append(signal)

    mon = NetworkMonitor("http://127.0.0.1:1", watch_hosts=("pasgo.vn",), on_signal=on_signal)

    async def fake_send(
        method: str, session_id: str | None = None, *, msg_id: int | None = None, **params: Any
    ) -> None:
        if method == "Network.getResponseBody" and msg_id is not None:
            calls.append(msg_id)

    mon._send = fake_send  # type: ignore[method-assign]

    async def load(rid: str, *, size: int = 900, mime: str = "text/html") -> None:
        response = {"url": "https://pasgo.vn/x", "status": 200, "mimeType": mime}
        await mon._handle({"method": "Network.responseReceived", "sessionId": "S1",
                           "params": {"type": "Document", "requestId": rid,
                                      "response": response}})
        await mon._handle({"method": "Network.loadingFinished", "sessionId": "S1",
                           "params": {"requestId": rid, "encodedDataLength": size}})

    await load("1")
    assert got == []  # not GOOD before the content is known
    await mon._handle({"id": calls[-1], "result": {"body": "<h1>Access Denied</h1>"}})
    assert got == [Signal.BLOCK]
    await load("2")
    page = base64.b64encode("<p>xác minh bạn không phải robot</p>".encode()).decode()
    await mon._handle({"id": calls[-1], "result": {"body": page, "base64Encoded": True}})
    assert got[-1] == Signal.SUSPICIOUS
    await load("3")
    await mon._handle({"id": calls[-1], "error": {"message": "No data found"}})
    assert len(got) == 2  # unknown content says nothing
    await load("4", size=10_000_000)
    await load("5", mime="application/json")
    assert got[2:] == [Signal.GOOD, Signal.GOOD] and len(calls) == 3
    assert not mon._loading and not mon._bodies


async def test_monitor_tells_a_403_captcha_page_from_a_403_block() -> None:
    got: list[Signal] = []
    calls: list[int] = []

    async def on_signal(signal: Signal, url: str) -> None:
        got.append(signal)

    mon = NetworkMonitor("http://127.0.0.1:1", watch_hosts=("pasgo.vn",), on_signal=on_signal)

    async def fake_send(
        method: str, session_id: str | None = None, *, msg_id: int | None = None, **params: Any
    ) -> None:
        if method == "Network.getResponseBody" and msg_id is not None:
            calls.append(msg_id)

    mon._send = fake_send  # type: ignore[method-assign]

    async def load(rid: str, end: str = "Network.loadingFinished") -> None:
        response = {"url": "https://pasgo.vn/x", "status": 403, "mimeType": "text/html"}
        await mon._handle({"method": "Network.responseReceived", "sessionId": "S1",
                           "params": {"type": "Document", "requestId": rid,
                                      "response": response}})
        if end:
            await mon._handle({"method": end, "sessionId": "S1", "params": {"requestId": rid}})

    await load("1")
    await mon._handle({"id": calls[-1], "result": {"body": "<h1>Verify you are human</h1>"}})
    assert got == [Signal.SUSPICIOUS]
    await load("2")
    await mon._handle({"id": calls[-1], "result": {"body": "<h1>Too many requests</h1>"}})
    await load("3")
    await mon._handle({"id": calls[-1], "error": {"message": "No data found"}})
    await load("4", end="Network.loadingFailed")
    await load("5", end="")  # still loading when the browser goes away
    await mon.stop()
    assert got[1:] == [Signal.BLOCK] * 4
    await mon.stop()  # idempotent
    assert len(got) == 5


# --- trả IP, chặn cứng, IP thay thế, ưu tiên loại IP ----------------------------------------










async def test_abandoned_binding_expires_but_a_busy_one_does_not() -> None:
    clock = FakeClock()
    sm = _pool(_ip("IP01"), _ip("IP02"), clock=clock)
    first, busy = await sm.acquire("dead"), await sm.acquire("busy")
    assert first is not None and busy is not None
    clock.advance(3600)
    assert await sm.acquire("new") is None  # within the TTL: both still held
    await sm.report("busy", Signal.GOOD)
    clock.advance(3601)
    lease = await sm.acquire("new")
    assert lease is not None and lease.ip_id == first.ip_id
    assert set(await sm.store.all()) == {"busy", "new"}




@pytest.mark.parametrize("signal", [Signal.SUSPICIOUS, Signal.RATE_LIMIT])
async def test_captcha_and_rate_limit_only_cost_points(signal: Signal) -> None:
    sm = _pool(_ip("IP01"))
    await sm.acquire("S1", site="pasgo")
    change = await sm.report("S1", signal, site="pasgo")
    again = await sm.acquire("S1", site="pasgo")
    assert change is not None and change["pool_after"] == Pool.ACTIVE
    assert again is not None and again.sticky and again.ip_id == "IP01"


async def test_good_answers_do_not_end_a_quarantine() -> None:
    sm = _pool(_ip("IP01"))
    await sm.quarantine("IP01", site="pasgo")
    change = await sm.report_ip("IP01", Signal.GOOD, site="pasgo", count=50)
    assert change is not None and change["pool_after"] == Pool.QUARANTINE


async def test_replacement_same_country_then_asn_and_avoids_the_24() -> None:
    def pool(*ips: IpRecord) -> SessionManager:
        return _pool(_ip("IP01", 90, address="1.1.1.5"), *ips)

    async def replacement(sm: SessionManager) -> str | None:
        await sm.quarantine("IP01")
        lease = await sm.acquire("new", replacing="IP01")
        return lease.ip_id if lease else None

    same24 = _ip("IP02", 100, address="1.1.1.9")
    same_asn = _ip("IP03", 85, address="1.1.2.9")
    other_asn = _ip("IP04", 99, asn="VNPT", address="2.2.2.2")
    abroad = _ip("IP05", 100, country="SG", address="3.3.3.3")
    assert await replacement(pool(same24, same_asn, other_asn, abroad)) == "IP03"
    assert await replacement(pool(same24, other_asn, abroad)) == "IP04"
    assert await replacement(pool(same24, abroad)) == "IP05"
    assert await replacement(pool(same24)) == "IP02"  # last resort
    assert _ip("IP06").subnet is None and _ip("IP07", address="junk").subnet is None


async def test_residential_before_mobile_before_datacenter() -> None:
    sm = _pool(_ip("IP01", 100, ip_type=IpType.DATACENTER), _ip("IP02", 98, ip_type=IpType.MOBILE),
               _ip("IP03", 92))
    order = [(await sm.acquire(s, Criteria(country="VN", min_score=90))).ip_id  # type: ignore[union-attr]
             for s in ("A", "B", "C")]
    assert order == ["IP03", "IP02", "IP01"]


async def test_threshold_is_on_rank_not_on_raw_score() -> None:
    inv = IpInventory([_ip("IP01", 95, asn="AWS", good=60, bad=40),
                       _ip("IP02", 85, asn="VNPT", good=99, bad=1)], clock=FakeClock())
    found = SessionManager(inv).allocator.candidates(Criteria(min_score=90), Pool.ACTIVE)
    assert [ip.ip_id for ip in found] == ["IP02"]  # 85+10 > 90, 95-15 is not




# --- địa chỉ thoát thật và thông tin thật -------------------------------------------------


async def test_failover_never_lands_on_the_address_just_blocked() -> None:
    sm = _pool(_ip("IP01", 99, address="9.9.9.1"), _ip("IP02", 98, address="9.9.9.1"),
               _ip("IP03", 91, address="9.9.9.3"))
    await sm.acquire("S1", Criteria(), site="pasgo")
    for _ in range(3):
        await sm.report("S1", Signal.BLOCK, site="pasgo")
    lease = await sm.acquire("S1", Criteria(), site="pasgo")
    assert lease is not None and lease.ip_id == "IP03"
    assert await sm.acquire("S2", Criteria(), site="pasgo") is None  # IP02 = banned address
    other = await sm.acquire("S3", Criteria(), site="tablecheck")
    assert other is not None and other.ip_id in ("IP01", "IP02")  # ban is per site


async def test_no_other_address_means_no_ip() -> None:
    sm = _pool(_ip("IP01", 99, address="9.9.9.1"), _ip("IP02", 98, address="9.9.9.1"))
    await sm.acquire("S1", Criteria(), site="pasgo")
    for _ in range(3):
        await sm.report("S1", Signal.BLOCK, site="pasgo")
    assert await sm.acquire("S1", Criteria(), site="pasgo") is None


async def test_session_leaves_when_its_address_is_burned_through_another_proxy() -> None:
    sm = _pool(_ip("IP01", 99, address="9.9.9.1"), _ip("IP02", 98), _ip("IP03", 91))
    await sm.acquire("S1", Criteria(), site="pasgo")
    await sm.acquire("S2", Criteria(), site="pasgo")
    sm.inventory._ips["IP02"].address = "9.9.9.1"  # found out by a later health check
    for _ in range(3):
        await sm.report("S1", Signal.BLOCK, site="pasgo")
    lease = await sm.acquire("S2", Criteria(), site="pasgo")
    assert lease is not None and lease.ip_id == "IP03"


async def test_shared_address_shares_the_session_limit_and_a_dead_proxy_burns_nothing() -> None:
    sm = _pool(_ip("IP01", 99, address="9.9.9.1"), _ip("IP02", 98, address="9.9.9.1"))
    assert await sm.acquire("S1", Criteria()) is not None
    assert await sm.acquire("S2", Criteria()) is None
    await sm.release("S1")
    for _ in range(3):
        await sm.report_ip("IP01", Signal.PROXY_ERROR)
    lease = await sm.acquire("S2", Criteria())
    assert lease is not None and lease.ip_id == "IP02"


async def test_health_check_replaces_declared_facts() -> None:
    sm = _pool(_ip("X", 98, country="US", asn="AWS", ip_type=IpType.DATACENTER),
               _ip("Y", 97, country="VN", asn="Viettel"))
    seen = {"X": ExitInfo("9.9.9.1", "VN", "AS7552 Viettel Group"),
            "Y": ExitInfo("9.9.9.2", "US", "AS16509 Amazon.com, Inc.")}
    sm.inventory._ips["X"].proxy_url, sm.inventory._ips["Y"].proxy_url = "http://x", "http://y"
    ids = {"http://x": "X", "http://y": "Y"}

    async def probe(proxy_url: str, url: str, timeout: float) -> ExitInfo:
        return seen[ids[proxy_url]]

    report = await ProxyHealthChecker(sm, probe=probe).run_once()
    assert report.mismatch == {"X": ["country", "asn"], "Y": ["country", "type", "asn"]}
    us = await sm.acquire("S1", Criteria(country="US"))
    assert us is not None and us.ip_id == "Y" and us.country == "US"
    assert us.ip_type == IpType.DATACENTER
    assert await sm.acquire("S2", Criteria(country="US")) is None
    assert await sm.acquire("S3", VN_RES) is None  # X is declared datacenter: stays so
    no_cloud = Criteria(country="VN", asn_deny=("aws",))
    assert await sm.acquire("S4", no_cloud) is None  # declared AND observed must be clean


async def test_verified_only_leases_nothing_unseen() -> None:
    inv = IpInventory([_ip("IP01", 99)], clock=FakeClock())
    rep = ReputationEngine(inv)
    sm = SessionManager(inv, reputation=rep,
                        allocator=IpAllocator(inv, rep, verified_only=True))
    assert await sm.acquire("S1", Criteria(country="VN")) is None
    ip01 = inv._ips["IP01"]
    ip01.address = "9.9.9.1"
    assert await sm.acquire("S1", Criteria(country="VN")) is None  # country not seen
    ip01.exit_country, ip01.exit_org = "VN", "AS7552 Viettel Group"
    assert await sm.acquire("S1", VN_RES) is not None
    ip01.exit_country = "US"  # the exit moved: a sticky session does not follow it
    assert await sm.acquire("S1", Criteria(country="VN")) is None


def test_parse_exit_accepts_common_services_only() -> None:
    org = "AS7552 Viettel Group"
    assert parse_exit({"ip": "9.9.9.9", "country": "VN", "org": org}) == ExitInfo(
        "9.9.9.9", "VN", org)
    assert parse_exit({"ip": "9.9.9.9", "country": "Vietnam", "country_iso": "VN",
                       "asn": "AS7552", "asn_org": "Viettel Group"}) == ExitInfo(
        "9.9.9.9", "VN", org)
    assert parse_exit("9.9.9.9") == ExitInfo("9.9.9.9")
    for bad in ("<html>captive portal</html>", {"error": "rate limited"}, ""):
        with pytest.raises(ValueError, match="does not appear"):
            parse_exit(bad)
