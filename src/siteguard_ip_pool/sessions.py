"""Session Manager — Session → IP, sticky, with failover.

* First lease: the Allocator picks the best IP and the mapping is stored
  (``Session_A → IP01``), in memory or in Redis (``BC_IP_REDIS_URL``).
* Sticky: every later attempt of the same session (login → search → checkout, the resume
  after OTP…) gets the same IP while it is Active or Warning.
* Failover: once the IP is in Quarantine (or disabled / gone), the next acquire picks a
  replacement and rewrites the mapping (``Session_A → IP08``).
* Hard block: the caller ends the session (:meth:`release`) and starts one with a new id,
  passing the blocked IP as ``replacing`` so the Allocator stays close to its network.
* A binding whose IP has been idle for ``ttl_seconds`` was abandoned (crash, closed chat):
  the next acquire drops it, so it cannot hold the IP forever.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from siteguard_ip_pool.allocator import IpAllocator
from siteguard_ip_pool.inventory import (
    IpInventory,
    JsonFileBackend,
    retry_denied,
)
from siteguard_ip_pool.models import (
    Criteria,
    IpRecord,
    Lease,
    Pool,
    Signal,
)
from siteguard_ip_pool.reputation import ReputationEngine

_logger = logging.getLogger("siteguard_ip_pool")
_STICKY_POOLS = (Pool.ACTIVE, Pool.WARNING)


class SessionStore(Protocol):
    async def get(self, session_id: str) -> str | None: ...
    async def set(self, session_id: str, ip_id: str) -> None: ...
    async def delete(self, session_id: str) -> None: ...
    async def all(self) -> dict[str, str]: ...


class InMemorySessionStore:
    def __init__(self) -> None:
        self._map: dict[str, str] = {}

    async def get(self, session_id: str) -> str | None:
        return self._map.get(session_id)

    async def set(self, session_id: str, ip_id: str) -> None:
        self._map[session_id] = ip_id

    async def delete(self, session_id: str) -> None:
        self._map.pop(session_id, None)

    async def all(self) -> dict[str, str]:
        return dict(self._map)


class JsonFileSessionStore:
    """Mapping in one JSON file next to the inventory: workers on one machine share it."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = JsonFileBackend(path)  # reuse its lock file logic

    async def _read(self) -> dict[str, str]:
        if not self.path.is_file():
            return {}
        text = await retry_denied(self.path.read_text, encoding="utf-8")
        return dict(json.loads(text or "{}"))

    async def _write(self, data: dict[str, str]) -> None:
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        await asyncio.to_thread(tmp.write_text, json.dumps(data), encoding="utf-8")
        await retry_denied(os.replace, tmp, self.path)

    async def get(self, session_id: str) -> str | None:
        return (await self._read()).get(session_id)

    async def set(self, session_id: str, ip_id: str) -> None:
        async with self._lock.lock():
            data = await self._read()
            data[session_id] = ip_id
            await self._write(data)

    async def delete(self, session_id: str) -> None:
        async with self._lock.lock():
            data = await self._read()
            if data.pop(session_id, None) is not None:
                await self._write(data)

    async def all(self) -> dict[str, str]:
        return await self._read()


class RedisSessionStore:
    """Mapping in one Redis hash (needs the optional ``redis`` package)."""

    def __init__(self, url: str, *, key: str = "bc:ip_sessions", client: Any = None) -> None:
        if client is None:
            import redis.asyncio as aioredis  # lazy: optional dependency

            client = aioredis.from_url(url, decode_responses=True)
        self._r = client
        self._key = key

    async def get(self, session_id: str) -> str | None:
        return await self._r.hget(self._key, session_id)

    async def set(self, session_id: str, ip_id: str) -> None:
        await self._r.hset(self._key, session_id, ip_id)

    async def delete(self, session_id: str) -> None:
        await self._r.hdel(self._key, session_id)

    async def all(self) -> dict[str, str]:
        return dict(await self._r.hgetall(self._key))


class SessionManager:
    def __init__(
        self,
        inventory: IpInventory,
        *,
        store: SessionStore | None = None,
        reputation: ReputationEngine | None = None,
        allocator: IpAllocator | None = None,
        ttl_seconds: float = 2 * 3600,
    ) -> None:
        self.ttl = timedelta(seconds=ttl_seconds)
        self.inventory = inventory
        self.store: SessionStore = store or InMemorySessionStore()
        self.reputation = reputation or ReputationEngine(inventory)
        self.allocator = allocator or IpAllocator(inventory, self.reputation)

    async def current(self, session_id: str) -> IpRecord | None:
        ip_id = await self.store.get(session_id)
        return self.inventory.get(ip_id) if ip_id else None

    async def acquire(
        self,
        session_id: str,
        criteria: Criteria | None = None,
        *,
        site: str | None = None,
        replacing: str | None = None,
    ) -> Lease | None:
        """Same IP as before if ``site`` still sees it as usable, else the best fitting one.

        ``replacing``: IP of the ended session this one takes over from.

        Runs in an inventory transaction: workers sharing the inventory never hand the same
        last free IP to two sessions, nor decide on a stale score.
        """
        criteria = criteria or Criteria()
        async with self.inventory.transaction():
            current_id = await self.store.get(session_id)
            current = self.inventory.get(current_id) if current_id else None
            burned = self.inventory.burned_addresses(site)
            if current is not None and self._keeps(current, criteria, site, burned):
                self._touch(current)
                return self._lease(session_id, current, site, sticky=True)

            mapping = await self.store.all()
            mapping.pop(session_id, None)
            await self._drop_abandoned(mapping)
            old_id = current_id or replacing
            # proxies leaving through one address are one IP: same load, same ban
            exit_of = {ip.ip_id: ip.address or ip.ip_id for ip in self.inventory.all()}
            load = Counter(exit_of.get(i, i) for i in mapping.values())
            avoid = burned | ({exit_of[current.ip_id]} if current is not None else set())
            exclude = frozenset(
                {i for i, exit_ in exit_of.items() if exit_ in avoid}
                | ({current_id} if current_id else set())
            )
            picked = self.allocator.pick(
                criteria,
                load=lambda i: load[exit_of.get(i, i)],
                exclude=exclude,
                site=site,
                like=self.inventory.get(old_id) if old_id else None,
            )
            if picked is None:
                _logger.warning(
                    "no egress ip fits",
                    extra={"session_id": session_id, "site": site, "criteria": repr(criteria),
                           **self.inventory.counts(site)},
                )
                if current_id:
                    await self.store.delete(session_id)
                return None
            await self.store.set(session_id, picked.ip.ip_id)
            self._touch(picked.ip)
            failover_from = old_id if old_id != picked.ip.ip_id else None
            if failover_from:
                _logger.info(
                    "session failover",
                    extra={"session_id": session_id, "site": site, "from": failover_from,
                           "to": picked.ip.ip_id},
                )
            return self._lease(
                session_id,
                picked.ip,
                site,
                failover_from=failover_from,
                fallback=picked.fallback,
            )

    @staticmethod
    def _keeps(
        ip: IpRecord, criteria: Criteria, site: str | None, burned: set[str]
    ) -> bool:
        """May the session stay on its IP? Not once its exit is banned or turned out wrong."""
        if ip.effective(site)[1] not in _STICKY_POOLS or ip.address in burned:
            return False
        observed = ip.exit_country or ip.exit_org
        return not observed or criteria.matches(ip)

    async def report(
        self,
        session_id: str,
        signal: Signal,
        *,
        site: str | None = None,
        count: int = 1,
    ) -> dict[str, object] | None:
        """Ban Detection → Reputation Engine for the IP this session is on."""
        ip_id = await self.store.get(session_id)
        if ip_id is None:
            return None
        return await self.report_ip(ip_id, signal, site=site, count=count)

    async def report_ip(
        self, ip_id: str, signal: Signal, *, site: str | None = None, count: int = 1
    ) -> dict[str, object] | None:
        async with self.inventory.transaction():
            change = self.reputation.apply(ip_id, signal, site=site, count=count)
            ip = self.inventory.get(ip_id)
            if ip is not None:
                self._touch(ip)  # traffic: the binding is alive
        if change and change["pool_after"] == Pool.QUARANTINE:
            change["failover_next"] = True  # the next acquire moves the session
        return change

    async def quarantine(self, ip_id: str, *, site: str | None = None) -> None:
        """Hard block on ``site``: the IP rests there from now on (idempotent)."""
        async with self.inventory.transaction():
            self.reputation.quarantine(ip_id, site=site)

    async def release(self, session_id: str) -> None:
        await self.store.delete(session_id)

    def _touch(self, ip: IpRecord) -> None:
        ip.last_used_at = self.inventory.clock.utc_now().isoformat()

    async def _drop_abandoned(self, mapping: dict[str, str]) -> None:
        """Remove bindings (from the store and ``mapping``) whose IP has long been idle."""
        oldest = self.inventory.clock.utc_now() - self.ttl
        for session_id, ip_id in list(mapping.items()):
            ip = self.inventory.get(ip_id)
            used = ip.last_used_at if ip is not None else None
            if used is None or datetime.fromisoformat(used) < oldest:
                await self.store.delete(session_id)
                del mapping[session_id]
                _logger.warning(
                    "abandoned ip binding dropped",
                    extra={"session_id": session_id, "ip_id": ip_id},
                )

    @staticmethod
    def _lease(
        session_id: str,
        ip: IpRecord,
        site: str | None,
        *,
        sticky: bool = False,
        failover_from: str | None = None,
        fallback: bool = False,
    ) -> Lease:
        score, pool = ip.effective(site)
        return Lease(
            session_id=session_id,
            ip_id=ip.ip_id,
            proxy_url=ip.proxy_url,
            pool=pool,
            score=score,
            country=ip.real_country,
            ip_type=ip.real_type,
            asn=ip.real_asn,
            sticky=sticky,
            failover_from=failover_from,
            fallback=fallback or pool == Pool.WARNING,
            site_id=site,
        )
