"""IP pool for SiteGuard: inventory, reputation, pools, sticky sessions, routing.

::

    Agent → Session Manager → IP Allocator → Reputation Engine → IP Inventory
          → Pool Manager (Active > 80 · Warning 50–80 · Quarantine < 50)
          → Routing Layer (3proxy / mubeng / WireGuard endpoint per IP) → Website

Off unless ``BC_IP_INVENTORY_PATH`` points at an inventory JSON file (see
:func:`build_ip_pool`). The site-level budgets and circuit breaker of
:class:`SiteGuard` still apply on top: a block pauses the *site*, and quarantines the *IP*.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from siteguard_ip_pool.allocator import Allocation, IpAllocator
from siteguard_ip_pool.clock import Clock
from siteguard_ip_pool.health import (
    ExitInfo,
    HealthReport,
    ProxyHealthChecker,
    httpx_probe,
)
from siteguard_ip_pool.inventory import (
    InventoryBackend,
    IpInventory,
    JsonFileBackend,
    MemoryBackend,
    PoolManager,
    PoolThresholds,
    RedisBackend,
)
from siteguard_ip_pool.models import (
    Criteria,
    IpRecord,
    IpType,
    Lease,
    Pool,
    Signal,
    SiteRep,
)
from siteguard_ip_pool.monitor import (
    NetworkMonitor,
    classify_response,
    host_matches,
)
from siteguard_ip_pool.reputation import (
    BanDetector,
    ReputationEngine,
    ScoringRules,
)
from siteguard_ip_pool.routing import (
    ChromiumProxyRouter,
    RouteHandle,
    Router,
    StaticRouter,
)
from siteguard_ip_pool.sessions import (
    InMemorySessionStore,
    JsonFileSessionStore,
    RedisSessionStore,
    SessionManager,
    SessionStore,
)


class IpPoolSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="BC_IP_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    inventory_path: Path | None = Field(
        default=None, description="JSON inventory; None = IP pool off (direct connection)"
    )
    redis_url: str | None = Field(default=None, description="Inventory + Session → IP map in Redis")
    router: str = Field(default="chromium", pattern="^(chromium|static)$")
    chromium_path: str | None = None
    headless: bool | None = None
    max_sessions_per_ip: int = Field(default=1, ge=1)
    session_ttl_seconds: float = Field(
        default=7200.0, gt=0, description="Drop Session → IP bindings idle this long"
    )
    monitor: bool = Field(default=True, description="Per-request ban detection over CDP")
    health_interval_seconds: float = Field(default=600.0, ge=0, description="0 = off")
    health_url: str = "https://ipinfo.io/json"  # must answer with country + org
    require_verified: bool = Field(
        default=True, description="Lease only exits the health check has seen (if it is on)"
    )


@dataclass(slots=True)
class IpPool:
    sessions: SessionManager
    router: Router
    health: ProxyHealthChecker | None  # start() it inside the running event loop
    health_interval_seconds: float = 0.0


def build_ip_pool(
    settings: IpPoolSettings | None = None, *, clock: Clock | None = None
) -> IpPool | None:
    """Wire the pool from env; ``None`` when no inventory is configured.

    With ``BC_IP_REDIS_URL`` both the inventory and the Session → IP map live in Redis
    (several workers / machines); otherwise the inventory is the JSON file (several workers
    on one machine) and the map a JSON file beside it.
    """
    cfg = settings or IpPoolSettings()
    if cfg.inventory_path is None:
        return None
    backend: InventoryBackend
    store: SessionStore
    if cfg.redis_url:
        backend, store = RedisBackend.from_url(cfg.redis_url), RedisSessionStore(cfg.redis_url)
    else:
        backend = JsonFileBackend(cfg.inventory_path)
        store = JsonFileSessionStore(cfg.inventory_path.with_suffix(".sessions.json"))
    # with Redis, the JSON file only seeds an empty hash on first use
    seed = JsonFileBackend(cfg.inventory_path) if cfg.redis_url else None
    inventory = IpInventory(backend=backend, seed=seed, clock=clock)
    reputation = ReputationEngine(inventory)
    manager = SessionManager(
        inventory,
        store=store,
        reputation=reputation,
        allocator=IpAllocator(
            inventory,
            reputation,
            max_sessions_per_ip=cfg.max_sessions_per_ip,
            verified_only=cfg.require_verified and cfg.health_interval_seconds > 0,
        ),
        ttl_seconds=cfg.session_ttl_seconds,
    )
    router: Router = (
        ChromiumProxyRouter(cfg.chromium_path, headless=cfg.headless, monitor=cfg.monitor)
        if cfg.router == "chromium"
        else StaticRouter()
    )
    health = (
        ProxyHealthChecker(manager, url=cfg.health_url)
        if cfg.health_interval_seconds > 0
        else None
    )
    return IpPool(manager, router, health, cfg.health_interval_seconds)


__all__ = [
    "Allocation",
    "BanDetector",
    "ChromiumProxyRouter",
    "Criteria",
    "ExitInfo",
    "HealthReport",
    "InMemorySessionStore",
    "InventoryBackend",
    "IpAllocator",
    "IpInventory",
    "IpPool",
    "IpPoolSettings",
    "IpRecord",
    "IpType",
    "JsonFileBackend",
    "JsonFileSessionStore",
    "Lease",
    "MemoryBackend",
    "NetworkMonitor",
    "Pool",
    "PoolManager",
    "PoolThresholds",
    "ProxyHealthChecker",
    "RedisBackend",
    "RedisSessionStore",
    "ReputationEngine",
    "RouteHandle",
    "Router",
    "ScoringRules",
    "SessionManager",
    "SessionStore",
    "Signal",
    "SiteRep",
    "StaticRouter",
    "build_ip_pool",
    "classify_response",
    "host_matches",
    "httpx_probe",
]
