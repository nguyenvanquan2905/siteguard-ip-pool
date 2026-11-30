"""Ban Detection + IP Reputation Engine.

Ban Detection turns what the website did (HTTP status, HTML, CAPTCHA event, or a finished
browser-use attempt's ``failure_code``) into a :class:`Signal`::

    200 OK → GOOD · 403 → BLOCK · 429 → RATE_LIMIT · CAPTCHA → SUSPICIOUS

The Reputation Engine folds signals into the IP's score (0–100): a good answer slowly
earns points back, a bad one costs points, and back-to-back bad signals cost more each time
(``escalation``). After every change the Pool Manager re-files the IP. ASN statistics adjust
the *ranking* (not the score itself): reliable networks are preferred, cloud ranges sink.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from siteguard_ip_pool.codes import FailureCode
from siteguard_ip_pool.inventory import IpInventory
from siteguard_ip_pool.models import (
    BAD_SIGNALS,
    IpRecord,
    Pool,
    Signal,
    SiteRep,
)
from siteguard_ip_pool.pages import classify_page

# --- Ban Detection -----------------------------------------------------------

_RATE_RE = re.compile(r"too many requests|rate limit|quá nhiều yêu cầu|slow down", re.I)
_PROXY_ERR_RE = re.compile(
    r"ERR_PROXY|ERR_TUNNEL|ERR_SOCKS|proxy (?:connection|authentication)|"
    r"407 Proxy Authentication",
    re.I,
)

_FROM_CODE: dict[str, Signal] = {
    FailureCode.SITE_BLOCKED: Signal.BLOCK,
    FailureCode.RATE_LIMITED: Signal.RATE_LIMIT,
    FailureCode.CHALLENGE: Signal.SUSPICIOUS,
    FailureCode.BROWSER_USE_TIMEOUT: Signal.TIMEOUT,
}
# Our own failures, or no request reached the site: say nothing about the IP.
_SILENT_CODES: frozenset[str] = frozenset(
    {
        FailureCode.BROWSER_USE_MAX_STEPS,
        FailureCode.AGENT_REPORTED_FAILURE,
        FailureCode.LLM_UNAVAILABLE,
        FailureCode.PROMPT_INJECTION_DETECTED,
        FailureCode.POLICY_DENIED,
        FailureCode.BUDGET_EXCEEDED,
        FailureCode.CIRCUIT_OPEN,
        FailureCode.SITE_NOT_CONFIGURED,
        FailureCode.TIER_NOT_SUPPORTED,
        FailureCode.BROWSER_USE_UNAVAILABLE,
        FailureCode.NO_EGRESS_IP,
    }
)


class BanDetector:
    """Classifies website responses; stateless."""

    @staticmethod
    def classify(
        status: int | None = None, html: str | None = None, *, captcha: bool = False
    ) -> Signal:
        if captcha:
            return Signal.SUSPICIOUS
        if status == 407:
            return Signal.PROXY_ERROR
        if status == 429:
            return Signal.RATE_LIMIT
        if status == 403:
            return Signal.BLOCK
        if status is not None and status in (502, 503, 504) and html and _RATE_RE.search(html):
            return Signal.RATE_LIMIT
        if html:
            return classify_page(html) or Signal.GOOD
        return Signal.GOOD

    @staticmethod
    def from_outcome(failure_code: str | None, error_message: str | None = None) -> Signal | None:
        """Signal of a finished browser-use attempt (``None`` = says nothing about the IP)."""
        if error_message and _PROXY_ERR_RE.search(error_message):
            return Signal.PROXY_ERROR
        if failure_code is None:
            return Signal.GOOD
        if failure_code in _FROM_CODE:
            return _FROM_CODE[failure_code]
        if failure_code in _SILENT_CODES or failure_code == FailureCode.BROWSER_USE_ERROR:
            return None
        return Signal.GOOD  # the site answered (slot full, no online form, OTP asked…)


# --- Reputation Engine -------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScoringRules:
    penalties: dict[Signal, float] = field(
        default_factory=lambda: {
            Signal.TIMEOUT: 1.0,
            Signal.SUSPICIOUS: 5.0,
            Signal.RATE_LIMIT: 7.0,
            Signal.BLOCK: 15.0,
            Signal.PROXY_ERROR: 25.0,
        }
    )
    recover_per_good: float = 0.5  # points earned back per GOOD answer
    escalation: float = 0.5  # each consecutive bad signal costs +50 % more
    max_escalation: float = 2.0  # …but never more than 2x the base penalty (403 → max -30)
    max_score: float = 100.0
    global_weight: float = 0.25  # share of a per-site signal that hits the overall score
    # ASN ranking adjustment, from the observed success rate of all IPs in that ASN
    asn_min_samples: int = 20
    asn_bonus_rate: float = 0.95  # success rate >= 95 % → +bonus
    asn_bonus: float = 10.0
    asn_malus_rate: float = 0.70  # success rate < 70 % → -malus
    asn_malus: float = 15.0
    asn_overrides: dict[str, float] = field(default_factory=dict)  # {"aws": -15}


class ReputationEngine:
    def __init__(self, inventory: IpInventory, rules: ScoringRules | None = None) -> None:
        self.inventory = inventory
        self.rules = rules or ScoringRules()

    def apply(
        self, ip_id: str, signal: Signal, *, site: str | None = None, count: int = 1
    ) -> dict[str, object] | None:
        """Fold ``count`` identical signals into one IP; returns the change (or None).

        With ``site``, a website signal hits the IP's reputation *on that site* in full and
        its overall score by ``global_weight`` (an IP banned everywhere does end up bad
        overall). A proxy error is the egress itself: overall score, in full. Changes stay in
        memory — call inside :meth:`IpInventory.transaction` to persist them.
        """
        ip = self.inventory.get(ip_id)
        if ip is None or count <= 0:
            return None
        now = self.inventory.clock.utc_now()
        site_key = site.strip().lower() if site else None
        before_score, before_pool = ip.effective(site_key)
        per_site = site_key is not None and signal != Signal.PROXY_ERROR
        rep = ip.site(site_key) if per_site and site_key else None
        if rep is not None:
            self.inventory.pools.age(rep, now)
        for _ in range(count):
            if rep is not None:
                self._one(rep, signal, 1.0)
                # overall share: flat (the streak belongs to this site), no escalation
                self._one(ip, signal, self.rules.global_weight, escalate=False)
            else:
                self._one(ip, signal, 1.0)
        ip.last_signal = str(signal)
        self.inventory.pools.classify(ip, now, label=ip.ip_id)
        if rep is not None:
            self.inventory.pools.classify(rep, now, label=f"{ip.ip_id}@{site_key}")
        after_score, after_pool = ip.effective(site_key)
        return {
            "ip_id": ip.ip_id,
            "site": site_key,
            "signal": str(signal),
            "score_before": round(before_score, 1),
            "score_after": round(after_score, 1),
            "pool_before": str(before_pool),
            "pool_after": str(after_pool),
            "overall_score": round(ip.score, 1),
            "overall_pool": str(ip.status),
        }

    def quarantine(self, ip_id: str, *, site: str | None = None) -> None:
        """Hard block: straight to quarantine (on ``site`` only, when given), no new penalty.

        Idempotent, and it never restarts a rest already running. In memory, like `apply`.
        """
        ip = self.inventory.get(ip_id)
        if ip is None:
            return
        item: IpRecord | SiteRep = ip.site(site) if site else ip
        if item.status in (Pool.QUARANTINE, Pool.DISABLED):
            return
        item.score = min(item.score, self.inventory.pools.t.warning_from - 1)
        label = f"{ip_id}@{site}" if site else ip_id
        self.inventory.pools.classify(item, self.inventory.clock.utc_now(), label=label)

    def apply_batch(
        self, ip_id: str, counts: dict[Signal, int], *, site: str | None = None
    ) -> dict[str, object] | None:
        """A usage report: e.g. ``{GOOD: 499, TIMEOUT: 1}`` after 500 requests."""
        change: dict[str, object] | None = None
        first: dict[str, object] | None = None
        for signal, n in counts.items():
            change = self.apply(ip_id, signal, site=site, count=n) or change
            first = first or change
        if change and first:
            change["score_before"] = first["score_before"]
            change["pool_before"] = first["pool_before"]
        return change

    def _one(
        self, item: IpRecord | SiteRep, signal: Signal, weight: float, *, escalate: bool = True
    ) -> None:
        r = self.rules
        if signal == Signal.GOOD:
            item.good += 1
            if escalate:
                item.bad_streak = 0
            if item.status == Pool.QUARANTINE:
                return  # only rest ends a quarantine, not the tail of a blocked session
            item.score = min(r.max_score, item.score + r.recover_per_good * weight)
            return
        penalty = r.penalties.get(signal, 0.0) * weight
        if signal in BAD_SIGNALS:
            item.bad += 1
            if escalate:
                penalty *= min(r.max_escalation, 1 + r.escalation * item.bad_streak)
                item.bad_streak += 1
        item.score = max(0.0, item.score - penalty)

    # -- ASN ----------------------------------------------------------------
    def asn_stats(self) -> dict[str, tuple[int, int]]:
        """``{asn: (good, total)}`` over the whole inventory."""
        stats: dict[str, list[int]] = defaultdict(lambda: [0, 0])
        for ip in self.inventory.all():
            key = ip.asn_key
            stats[key][0] += ip.good
            stats[key][1] += ip.good + ip.bad
        return {k: (g, t) for k, (g, t) in stats.items()}

    def asn_adjustment(
        self, ip: IpRecord, stats: dict[str, tuple[int, int]] | None = None
    ) -> float:
        r = self.rules
        key = ip.asn_key
        for name in (key, ip.isp.lower()):
            if name and name in r.asn_overrides:
                return r.asn_overrides[name]
        good, total = (stats or self.asn_stats()).get(key, (0, 0))
        if total < r.asn_min_samples:
            return 0.0
        rate = good / total
        if rate >= r.asn_bonus_rate:
            return r.asn_bonus
        if rate < r.asn_malus_rate:
            return -r.asn_malus
        return 0.0

    def rank_key(
        self,
        ip: IpRecord,
        stats: dict[str, tuple[int, int]] | None = None,
        site: str | None = None,
    ) -> float:
        return ip.effective(site)[0] + self.asn_adjustment(ip, stats)

    def summary(self) -> dict[str, object]:
        counts = self.inventory.counts()
        return {
            "pools": {p: counts[p] for p in (Pool.ACTIVE, Pool.WARNING, Pool.QUARANTINE)},
            "total": counts["total"],
            "asn": {
                k: {"success_rate": round(g / t, 3) if t else None, "samples": t}
                for k, (g, t) in sorted(self.asn_stats().items())
            },
        }
