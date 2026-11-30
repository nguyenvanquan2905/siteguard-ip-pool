"""IP Inventory DB + Pool Manager.

The inventory is the single source of truth for every egress IP: its attributes (country,
ASN, ISP, type), its overall and per-site scores and statuses. :class:`PoolManager` files
each score into Active / Warning / Quarantine, lets scores heal with time and lets
quarantined IPs back in on probation after they have rested.

Storage (``InventoryBackend``): in memory, one JSON file guarded by a lock file, or a Redis
hash guarded by a Redis lock. Several worker processes share one file / one Redis: every
lease and every score change runs in :meth:`IpInventory.transaction` (lock → reload →
change → save), so no process works on a stale copy. ``shared/schema.py`` is a shared lock
file, so the module keeps no SQLite table of its own.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import time
from collections import Counter
from collections.abc import AsyncIterator, Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from siteguard_ip_pool.clock import Clock, SystemClock
from siteguard_ip_pool.models import IpRecord, Pool, Signal, SiteRep

_logger = logging.getLogger("siteguard_ip_pool")
Scored = IpRecord | SiteRep  # both carry score / status / bad_streak / timestamps


@dataclass(frozen=True, slots=True)
class PoolThresholds:
    active_above: float = 80.0  # score > 80 → Active
    warning_from: float = 50.0  # 50 <= score <= 80 → Warning; below → Quarantine
    quarantine_seconds: float = 24 * 3600  # rest before a quarantined IP may come back
    probation_score: float = 60.0  # score it comes back with (lands in Warning)
    recover_per_hour: float = 2.0  # idle healing outside quarantine, up to max_score
    max_score: float = 100.0


class PoolManager:
    def __init__(self, thresholds: PoolThresholds | None = None) -> None:
        self.t = thresholds or PoolThresholds()

    def pool_for(self, score: float) -> Pool:
        if score > self.t.active_above:
            return Pool.ACTIVE
        if score >= self.t.warning_from:
            return Pool.WARNING
        return Pool.QUARANTINE

    def classify(self, item: Scored, now: datetime, *, label: str = "") -> tuple[Pool, Pool]:
        """Re-derive ``item.status`` from its score; returns ``(before, after)``."""
        before = item.status
        if before == Pool.DISABLED:
            return before, before
        after = self.pool_for(item.score)
        if after == Pool.QUARANTINE and before != Pool.QUARANTINE:
            item.quarantined_at = now.isoformat()
        elif after != Pool.QUARANTINE:
            item.quarantined_at = None
        item.status = after
        if before != after:
            _logger.info(
                "ip moved pool",
                extra={"ip": label, "from": str(before), "to": str(after),
                       "score": round(item.score, 1)},
            )
        return before, after

    def age(self, item: Scored, now: datetime, *, label: str = "") -> None:
        """Bring a score up to date: rest in quarantine, or heal with idle time."""
        if item.status == Pool.DISABLED:
            return
        last = datetime.fromisoformat(item.scored_at) if item.scored_at else None
        item.scored_at = now.isoformat()
        if item.status == Pool.QUARANTINE:
            since = item.quarantined_at
            if since and now - datetime.fromisoformat(since) >= timedelta(
                seconds=self.t.quarantine_seconds
            ):
                item.score = max(item.score, self.t.probation_score)
                item.bad_streak = 0
                self.classify(item, now, label=label)
            return
        if last is not None and item.score < self.t.max_score:
            hours = max(0.0, (now - last).total_seconds() / 3600)
            item.score = min(self.t.max_score, item.score + hours * self.t.recover_per_hour)
            self.classify(item, now, label=label)

    def age_ip(self, ip: IpRecord, now: datetime) -> None:
        self.age(ip, now, label=ip.ip_id)
        for site_id, rep in ip.sites.items():
            self.age(rep, now, label=f"{ip.ip_id}@{site_id}")


# --- storage backends ------------------------------------------------------------


async def retry_denied[T](fn: Callable[..., T], *args: Any, **kw: Any) -> T:
    """Run a file operation off the loop; retry while Windows reports the file as in use."""
    wait = 0.005
    for _ in range(8):
        try:
            return await asyncio.to_thread(fn, *args, **kw)
        except PermissionError:
            await asyncio.sleep(wait)
            wait = min(0.1, wait * 2)
    return await asyncio.to_thread(fn, *args, **kw)


class InventoryBackend(Protocol):
    persistent: bool

    def lock(self) -> contextlib.AbstractAsyncContextManager[None]: ...
    async def load(self) -> list[dict[str, Any]] | None: ...  # None = nothing stored yet
    async def save(self, records: list[dict[str, Any]]) -> None: ...


class MemoryBackend:
    persistent = False

    @contextlib.asynccontextmanager
    async def lock(self) -> AsyncIterator[None]:
        yield

    async def load(self) -> list[dict[str, Any]] | None:
        return None

    async def save(self, records: list[dict[str, Any]]) -> None:
        return None


class JsonFileBackend:
    """One JSON file; ``<file>.lock`` (O_EXCL) serialises processes on the same machine."""

    persistent = True

    def __init__(self, path: Path, *, lock_timeout: float = 15.0, stale_after: float = 60.0):
        self.path = path
        self.lock_path = path.with_suffix(path.suffix + ".lock")
        self.lock_timeout = lock_timeout
        self.stale_after = stale_after
        self._raw: bytes | None = None  # read by version(), parsed by the load() after it
        self.saved_version: bytes | None = None  # digest of what this process saved last

    @contextlib.asynccontextmanager
    async def lock(self) -> AsyncIterator[None]:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        deadline = time.monotonic() + self.lock_timeout
        wait = 0.005  # short holds: retry fast, back off to 50 ms under contention
        while True:
            try:
                fd = os.open(self.lock_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                os.write(fd, str(os.getpid()).encode())
                os.close(fd)
                break
            except (FileExistsError, PermissionError) as exc:
                # Windows answers "access denied" while the previous holder's lock file is
                # still being deleted: contention too, unless it never clears.
                with contextlib.suppress(OSError):  # a crashed holder never unlocks
                    if time.time() - self.lock_path.stat().st_mtime > self.stale_after:
                        self.lock_path.unlink()
                        continue
                if time.monotonic() > deadline:
                    if isinstance(exc, PermissionError):
                        raise
                    raise TimeoutError(f"inventory lock busy: {self.lock_path}") from None
                await asyncio.sleep(wait)
                wait = min(0.05, wait * 2)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                await retry_denied(self.lock_path.unlink, missing_ok=True)

    async def load(self) -> list[dict[str, Any]] | None:
        if not self.path.is_file():
            return None
        data, self._raw = self._raw, None
        raw = json.loads(data if data is not None else await retry_denied(self.path.read_bytes))
        return list(raw.get("ips", []) if isinstance(raw, dict) else raw)

    async def save(self, records: list[dict[str, Any]]) -> None:
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        text = json.dumps({"ips": records}, ensure_ascii=False, separators=(",", ":"))
        data = text.encode("utf-8")
        await asyncio.to_thread(tmp.write_bytes, data)
        await retry_denied(os.replace, tmp, self.path)
        self.saved_version = hashlib.blake2b(data).digest()

    async def version(self) -> bytes | None:
        """Content digest: unchanged → no need to parse the file again.

        mtime + size is not enough: two same-size saves can share one timestamp tick.
        """
        self._raw = None
        if not self.path.is_file():
            return None
        self._raw = await retry_denied(self.path.read_bytes)
        return hashlib.blake2b(self._raw).digest()


class RedisBackend:
    """Records in one Redis hash, a Redis lock across processes and machines."""

    persistent = True

    def __init__(self, client: Any, *, key: str = "bc:ip_inventory", lock_timeout: float = 15.0):
        self._r = client
        self.key = key
        self.lock_timeout = lock_timeout

    @classmethod
    def from_url(cls, url: str, **kw: Any) -> RedisBackend:
        import redis.asyncio as aioredis  # lazy: optional dependency

        return cls(aioredis.from_url(url, decode_responses=True), **kw)

    @contextlib.asynccontextmanager
    async def lock(self) -> AsyncIterator[None]:
        lock = self._r.lock(
            f"{self.key}:lock", timeout=self.lock_timeout, blocking_timeout=self.lock_timeout
        )
        if not await lock.acquire():
            raise TimeoutError("inventory lock busy (redis)")
        try:
            yield
        finally:
            with contextlib.suppress(Exception):
                await lock.release()

    async def load(self) -> list[dict[str, Any]] | None:
        raw = await self._r.hgetall(self.key)
        return [json.loads(v) for v in raw.values()] if raw else None

    async def save(self, records: list[dict[str, Any]]) -> None:
        if records:
            await self._r.hset(
                self.key, mapping={r["ip_id"]: json.dumps(r, ensure_ascii=False) for r in records}
            )


# --- inventory -------------------------------------------------------------------


class IpInventory:
    def __init__(
        self,
        records: Iterable[IpRecord] = (),
        *,
        backend: InventoryBackend | None = None,
        seed: InventoryBackend | None = None,
        pools: PoolManager | None = None,
        clock: Clock | None = None,
    ) -> None:
        self.backend: InventoryBackend = backend or MemoryBackend()
        self.seed = seed  # read once when the backend holds nothing yet
        self.pools = pools or PoolManager()
        self.clock = clock or SystemClock()
        self._ips: dict[str, IpRecord] = {}
        self._local = asyncio.Lock()
        self._seen: object = None  # backend version our in-memory copy matches
        self._refreshed_at: datetime | None = None
        for record in records:
            self.upsert(record)

    # -- transactions ----------------------------------------------------------
    @contextlib.asynccontextmanager
    async def transaction(self) -> AsyncIterator[IpInventory]:
        """Exclusive, fresh view of the inventory; saved when the block exits cleanly."""
        async with self._local, self.backend.lock():
            await self._reload_locked()
            now = self.clock.utc_now()
            if self._refreshed_at is None or (now - self._refreshed_at).total_seconds() >= 1:
                self.refresh()  # sub-second ageing is ~0: defer it rather than lose it
            try:
                yield self
                await self._save_locked()
            except BaseException:
                # our copy may hold half a change: re-read what is stored next time
                self._seen = self._refreshed_at = None
                raise

    async def reload(self) -> None:
        async with self._local, self.backend.lock():
            await self._reload_locked()

    async def flush(self) -> None:
        """Write the in-memory records out (seeding a new file / hash)."""
        async with self._local, self.backend.lock():
            await self._save_locked()

    async def _version(self) -> object:
        version = getattr(self.backend, "version", None)
        return await version() if version is not None else None

    async def _save_locked(self) -> None:
        if not self.backend.persistent:
            return  # nothing to write: skip serialising every record
        await self.backend.save([ip.to_dict() for ip in self._ips.values()])
        self._seen = getattr(self.backend, "saved_version", None)

    async def _reload_locked(self) -> None:
        if not self.backend.persistent:
            return
        version = await self._version()
        if version is not None and version == self._seen:
            return  # nobody wrote since our own last load / save
        stored = await self.backend.load()
        if stored is None and self.seed is not None:
            stored = await self.seed.load()
        if stored is None:
            return  # nothing stored yet: keep (and on save, seed) what we have
        self._ips = {r.ip_id: r for r in (IpRecord.from_dict(d) for d in stored)}
        self._seen = version

    # -- records (call inside a transaction when the backend is shared) --------
    def upsert(self, record: IpRecord) -> IpRecord:
        now = self.clock.utc_now()
        self.pools.classify(record, now, label=record.ip_id)
        record.scored_at = record.scored_at or now.isoformat()
        self._ips[record.ip_id] = record
        return record

    def get(self, ip_id: str) -> IpRecord | None:
        return self._ips.get(ip_id)

    def all(self) -> list[IpRecord]:
        return list(self._ips.values())

    def in_pool(self, pool: Pool, site_id: str | None = None) -> list[IpRecord]:
        return [ip for ip in self._ips.values() if ip.effective(site_id)[1] == pool]

    def burned_addresses(self, site_id: str | None = None) -> set[str]:
        """Exit addresses the website itself put in quarantine (a dead proxy is not one)."""
        key = site_id.strip().lower() if site_id else None
        burned = set()
        for ip in self._ips.values():
            rep = ip.sites.get(key) if key else None
            on_site = rep is not None and rep.status == Pool.QUARANTINE
            overall = (
                ip.status == Pool.QUARANTINE
                and ip.health_failures == 0
                and ip.last_signal != Signal.PROXY_ERROR
            )
            if ip.address and (on_site or overall):
                burned.add(ip.address)
        return burned

    def disable(self, ip_id: str) -> None:
        self._ips[ip_id].status = Pool.DISABLED

    def enable(self, ip_id: str) -> None:
        ip = self._ips[ip_id]
        ip.status = Pool.ACTIVE
        self.pools.classify(ip, self.clock.utc_now(), label=ip_id)

    def refresh(self) -> None:
        """Age every score to now: healing, and rested quarantined IPs back on probation."""
        now = self.clock.utc_now()
        for ip in self._ips.values():
            self.pools.age_ip(ip, now)
        self._refreshed_at = now

    def counts(self, site_id: str | None = None) -> dict[str, int]:
        c = Counter(str(ip.effective(site_id)[1]) for ip in self._ips.values())
        return {p.value: c.get(p.value, 0) for p in Pool} | {"total": len(self._ips)}

    def __len__(self) -> int:
        return len(self._ips)
