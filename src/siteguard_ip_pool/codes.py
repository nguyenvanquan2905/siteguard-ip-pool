"""Outcome codes of a browsing attempt, as understood by BanDetector.from_outcome."""

from __future__ import annotations

from enum import StrEnum


class FailureCode(StrEnum):
    SITE_NOT_CONFIGURED = "SITE_NOT_CONFIGURED"
    TIER_NOT_SUPPORTED = "TIER_NOT_SUPPORTED"
    BROWSER_USE_UNAVAILABLE = "BROWSER_USE_UNAVAILABLE"
    BROWSER_USE_ERROR = "BROWSER_USE_ERROR"
    BROWSER_USE_TIMEOUT = "BROWSER_USE_TIMEOUT"
    BROWSER_USE_MAX_STEPS = "BROWSER_USE_MAX_STEPS"
    # LLM provider overloaded (503/529…) after retries: every AI tier shares the model,
    # so escalating to the next tier only burns time — stop and reschedule instead.
    LLM_UNAVAILABLE = "LLM_UNAVAILABLE"
    AGENT_REPORTED_FAILURE = "AGENT_REPORTED_FAILURE"
    SLOT_UNAVAILABLE = "SLOT_UNAVAILABLE"
    UNVERIFIED_CONFIRMATION = "UNVERIFIED_CONFIRMATION"
    PROMPT_INJECTION_DETECTED = "PROMPT_INJECTION_DETECTED"
    DEPOSIT_EXCEEDS_LIMIT = "DEPOSIT_EXCEEDS_LIMIT"
    # Site push-back (feeds SiteGuard circuit breaker) — never escalate to another tier
    SITE_BLOCKED = "SITE_BLOCKED"
    CHALLENGE = "CHALLENGE"
    RATE_LIMITED = "RATE_LIMITED"
    # SiteGuard refusals — no request reached the site
    POLICY_DENIED = "POLICY_DENIED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    CIRCUIT_OPEN = "CIRCUIT_OPEN"
    NO_EGRESS_IP = "NO_EGRESS_IP"
