"""IP Allocator — pick the best IP for a session.

Rules: new sessions take Active IPs only; the Warning pool is a fallback when no Active IP
fits; Quarantine / Disabled IPs are never handed out. An IP must match the site's country
(and types / ASNs) and its rank, score + ASN adjustment, must exceed ``min_score``.

Order among candidates: residential > mobile > datacenter, then fewest sessions already on
the IP (spread the load), then highest rank. A replacement for an IP that went bad first
avoids the old IP's /24 (sites often ban the whole range); within a type it prefers the same
country, then the same ASN, so the visitor's location shifts as little as possible.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from siteguard_ip_pool.inventory import IpInventory
from siteguard_ip_pool.models import (
    Criteria,
    IpRecord,
    IpType,
    Pool,
)
from siteguard_ip_pool.reputation import ReputationEngine

_TYPE_ORDER = {IpType.RESIDENTIAL: 0, IpType.MOBILE: 1, IpType.DATACENTER: 2}


@dataclass(slots=True)
class Allocation:
    ip: IpRecord
    fallback: bool  # came from the Warning pool


class IpAllocator:
    def __init__(
        self,
        inventory: IpInventory,
        reputation: ReputationEngine,
        *,
        max_sessions_per_ip: int = 1,
        verified_only: bool = False,
    ) -> None:
        self.inventory = inventory
        self.reputation = reputation
        self.max_sessions_per_ip = max_sessions_per_ip
        self.verified_only = verified_only  # only exits a health check has seen

    def candidates(
        self,
        criteria: Criteria,
        pool: Pool,
        *,
        load: Callable[[str], int] = lambda _ip: 0,
        exclude: frozenset[str] = frozenset(),
        site: str | None = None,
        like: IpRecord | None = None,
    ) -> list[IpRecord]:
        stats = self.reputation.asn_stats()

        def rank(ip: IpRecord) -> float:
            return self.reputation.rank_key(ip, stats, site)

        floor = criteria.min_score
        found = [
            ip
            for ip in self.inventory.in_pool(pool, site)
            if ip.ip_id not in exclude
            and criteria.matches(ip, verified_only=self.verified_only)
            and (floor is None or rank(ip) > floor)
            and load(ip.ip_id) < self.max_sessions_per_ip
        ]
        found.sort(
            key=lambda ip: (
                _same_subnet(ip, like),
                _TYPE_ORDER[ip.real_type],
                like is not None and ip.real_country != like.real_country,
                like is not None and ip.asn_key != like.asn_key,
                load(ip.ip_id),
                -rank(ip),
                ip.ip_id,
            )
        )
        return found

    def pick(
        self,
        criteria: Criteria,
        *,
        load: Callable[[str], int] = lambda _ip: 0,
        exclude: frozenset[str] = frozenset(),
        site: str | None = None,
        like: IpRecord | None = None,
    ) -> Allocation | None:
        """Best IP for ``site`` (scores as that site sees them). Call in a transaction.

        ``like``: the IP being replaced, see the module docstring.
        """
        kw = {"load": load, "exclude": exclude, "site": site, "like": like}
        active = self.candidates(criteria, Pool.ACTIVE, **kw)  # type: ignore[arg-type]
        if active:
            return Allocation(active[0], fallback=False)
        # short of IPs: drop the strict min_score, still Active first, then Warning
        relaxed = Criteria(
            country=criteria.country,
            ip_types=criteria.ip_types,
            asn_allow=criteria.asn_allow,
            asn_deny=criteria.asn_deny,
        )
        if criteria.min_score is not None:
            active = self.candidates(relaxed, Pool.ACTIVE, **kw)  # type: ignore[arg-type]
            if active:
                return Allocation(active[0], fallback=False)
        warning = self.candidates(relaxed, Pool.WARNING, **kw)  # type: ignore[arg-type]
        if warning:
            return Allocation(warning[0], fallback=True)
        return None


def _same_subnet(ip: IpRecord, like: IpRecord | None) -> bool:
    """Unknown exit addresses count as different."""
    return like is not None and like.subnet is not None and ip.subnet == like.subnet
