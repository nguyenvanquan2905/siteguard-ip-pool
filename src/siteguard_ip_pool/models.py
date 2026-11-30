"""IP pool data model: inventory records, pools, ban signals, leases."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, fields
from enum import StrEnum
from typing import Any


class IpType(StrEnum):
    RESIDENTIAL = "residential"
    MOBILE = "mobile"
    DATACENTER = "datacenter"


class Pool(StrEnum):
    """Status of an IP; derived from its score by :class:`PoolManager` (except DISABLED)."""

    ACTIVE = "active"  # score > 80 — handed to new sessions
    WARNING = "warning"  # 50 <= score <= 80 — only when no Active IP fits
    QUARANTINE = "quarantine"  # score < 50 — never handed out until it has rested
    DISABLED = "disabled"  # switched off by an operator


class Signal(StrEnum):
    """What the website did with one request / one attempt (Ban Detection output)."""

    GOOD = "GOOD"  # 200 OK / page served normally
    TIMEOUT = "TIMEOUT"  # no answer in time — weak evidence
    SUSPICIOUS = "SUSPICIOUS"  # CAPTCHA / bot check
    RATE_LIMIT = "RATE_LIMIT"  # 429 Too Many Requests
    BLOCK = "BLOCK"  # 403 Forbidden / "access denied" page
    PROXY_ERROR = "PROXY_ERROR"  # the egress itself failed (tunnel / proxy down)


BAD_SIGNALS: frozenset[Signal] = frozenset(
    {Signal.SUSPICIOUS, Signal.RATE_LIMIT, Signal.BLOCK, Signal.PROXY_ERROR}
)


POOL_RANK = {Pool.ACTIVE: 0, Pool.WARNING: 1, Pool.QUARANTINE: 2, Pool.DISABLED: 3}


@dataclass(slots=True)
class SiteRep:
    """Reputation of one IP *on one site*: a block on Pasgo says little about other sites."""

    score: float = 100.0
    status: Pool = Pool.ACTIVE
    good: int = 0
    bad: int = 0
    bad_streak: int = 0
    quarantined_at: str | None = None
    scored_at: str | None = None  # last time the score was brought up to date

    def __post_init__(self) -> None:
        self.status = Pool(str(self.status).lower())

    def to_dict(self) -> dict[str, Any]:
        # flat fields only: a plain getattr copy is ~5x faster than dataclasses.asdict
        data = {name: getattr(self, name) for name in _SITE_FIELDS}
        data["status"] = str(self.status)
        return data


@dataclass(slots=True)
class IpRecord:
    """One egress IP in the inventory (``IP Inventory DB`` row).

    ``score`` / ``status`` are the IP's *overall* health (proxy errors, bans across sites);
    ``sites`` holds its reputation per website. What a site sees is the worse of the two.
    """

    ip_id: str  # internal name ("IP01"); never shown to the end user
    proxy_url: str  # Routing Layer endpoint for this IP (3proxy / mubeng port, WG gateway…)
    country: str = ""  # ISO-3166 alpha-2, upper case ("VN")
    asn: str = ""  # "AS7552" or a label such as "Viettel"
    isp: str = ""
    ip_type: IpType = IpType.RESIDENTIAL
    score: float = 100.0
    status: Pool = Pool.ACTIVE
    good: int = 0  # lifetime counters, all sites (dashboard / ASN statistics)
    bad: int = 0
    bad_streak: int = 0  # consecutive bad signals, escalates the penalty
    quarantined_at: str | None = None  # ISO time it entered quarantine
    scored_at: str | None = None
    sites: dict[str, SiteRep] = field(default_factory=dict)
    last_used_at: str | None = None
    last_signal: str | None = None
    address: str | None = None  # public exit address seen by the health check (internal)
    exit_country: str | None = None  # what the health check saw, not what was declared
    exit_org: str | None = None  # "AS7552 Viettel Group"
    health_ok_at: str | None = None
    health_failures: int = 0  # consecutive failed health checks

    def __post_init__(self) -> None:
        self.ip_type = IpType(str(self.ip_type).lower())
        self.status = Pool(str(self.status).lower())
        self.country = self.country.strip().upper()
        self.sites = {
            k: v if isinstance(v, SiteRep) else SiteRep(**v) for k, v in self.sites.items()
        }

    @property
    def real_country(self) -> str:
        return self.exit_country or self.country

    @property
    def real_type(self) -> IpType:
        """Declared type, unless the exit network is a known hosting provider."""
        if self.exit_org and _HOSTING.search(self.exit_org):
            return IpType.DATACENTER
        return self.ip_type

    @property
    def real_asn(self) -> str:
        return self.exit_org or self.asn

    def mismatch(self) -> list[str]:
        """Declared facts the observed exit contradicts (``country`` / ``type`` / ``asn``)."""
        found = []
        if self.exit_country and self.country and self.exit_country != self.country:
            found.append("country")
        if self.real_type != self.ip_type:
            found.append("type")
        names = [n for n in (self.asn, self.isp) if n]
        if self.exit_org and names and not any(_in_org(n, self.exit_org) for n in names):
            found.append("asn")
        return found

    def site(self, site_id: str) -> SiteRep:
        return self.sites.setdefault(site_id.strip().lower(), SiteRep())

    def effective(self, site_id: str | None) -> tuple[float, Pool]:
        """(score, pool) as seen by ``site_id``: the worse of overall and per-site."""
        if not site_id or site_id.strip().lower() not in self.sites:
            return self.score, self.status
        rep = self.sites[site_id.strip().lower()]
        pool = max(self.status, rep.status, key=POOL_RANK.__getitem__)
        return min(self.score, rep.score), pool

    def to_dict(self) -> dict[str, Any]:
        data = {name: getattr(self, name) for name in _IP_FIELDS}
        data["ip_type"] = str(self.ip_type)
        data["status"] = str(self.status)
        data["sites"] = {k: v.to_dict() for k, v in self.sites.items()}
        return data

    @property
    def asn_key(self) -> str:
        if "asn" in self.mismatch():
            return self.real_asn.strip().lower()  # a wrong label earns no network bonus
        return (self.asn or self.isp).strip().lower()

    @property
    def subnet(self) -> str | None:
        """/24 (IPv6: /48) of the exit address; None until a health check has seen it."""
        try:
            addr = ipaddress.ip_address((self.address or "").strip())
        except ValueError:
            return None
        prefix = 24 if addr.version == 4 else 48
        return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IpRecord:
        known = set(cls.__dataclass_fields__)
        kwargs = {k: v for k, v in data.items() if k in known}
        if "type" in data and "ip_type" not in kwargs:
            kwargs["ip_type"] = data["type"]
        return cls(**kwargs)


_HOSTING = re.compile(
    r"amazon|\baws\b|google|microsoft|azure|digitalocean|\bovh\b|hetzner|linode|akamai|vultr|"
    r"choopa|constant company|oracle|alibaba|tencent|contabo|leaseweb|m247|datacamp|cloudflare",
    re.I,
)
_ALIASES = {"aws": ("amazon",), "azure": ("microsoft",)}


def _in_org(name: str, org: str) -> bool:
    words = (name, *_ALIASES.get(name.lower(), ()))
    return any(re.search(rf"\b{re.escape(w)}\b", org, re.I) for w in words)


_SITE_FIELDS = tuple(f.name for f in fields(SiteRep))
_IP_FIELDS = tuple(f.name for f in fields(IpRecord))


@dataclass(frozen=True, slots=True)
class Criteria:
    """Allocator filter: which IPs may serve a session."""

    country: str | None = None
    ip_types: tuple[IpType, ...] = ()  # empty = any type
    min_score: float | None = None  # rank (score + ASN adjustment) must exceed it; Allocator
    asn_allow: tuple[str, ...] = ()  # empty = any ASN / ISP
    asn_deny: tuple[str, ...] = ()

    def matches(self, ip: IpRecord, *, verified_only: bool = False) -> bool:
        """Attribute filters only; the Allocator checks ``min_score`` against the rank.

        Judged on what the health check observed; on declared facts where it saw nothing.

        ``verified_only``: a fact this filter asks for must have been observed.
        """
        if verified_only:
            if not ip.address or (self.country and not ip.exit_country):
                return False
            if (self.ip_types or self.asn_allow or self.asn_deny) and not ip.exit_org:
                return False
        if self.country and ip.real_country != self.country.upper():
            return False
        if self.ip_types and ip.real_type not in self.ip_types:
            return False
        org = ip.exit_org
        if org:
            if self.asn_allow and not any(_in_org(a, org) for a in self.asn_allow):
                return False
            if any(_in_org(a, org) for a in self.asn_deny):
                return False
        names = {ip.asn.lower(), ip.isp.lower()} - {""}
        if not org and self.asn_allow and not names & {a.lower() for a in self.asn_allow}:
            return False
        return not (self.asn_deny and names & {a.lower() for a in self.asn_deny})


@dataclass(slots=True)
class Lease:
    """Session → IP binding handed back by :class:`SessionManager`."""

    session_id: str
    ip_id: str
    proxy_url: str
    pool: Pool
    score: float
    country: str
    ip_type: IpType
    asn: str
    sticky: bool = False  # True: same IP as the session's previous attempt
    failover_from: str | None = None  # previous IP when the session was moved
    fallback: bool = False  # taken from the Warning pool because no Active IP fitted
    site_id: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def public(self) -> dict[str, Any]:
        """What may leave the backend: no IP id, address or proxy endpoint."""
        return {
            "pool": str(self.pool),
            "score": round(self.score),
            "country": self.country,
            "ip_type": str(self.ip_type),
            "sticky": self.sticky,
            "failover": self.failover_from is not None,
            "fallback": self.fallback,
        }
