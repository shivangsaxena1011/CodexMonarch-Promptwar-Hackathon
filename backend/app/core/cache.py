"""High-performance in-memory TTL cache for read-heavy and public endpoints."""
from __future__ import annotations

import time
from typing import Any, Optional

_CACHE: dict[str, tuple[float, Any]] = {}


def get_cached(key: str) -> Optional[Any]:
    """Retrieve an item from the in-memory cache if not expired."""
    entry = _CACHE.get(key)
    if entry is not None:
        expires_at, val = entry
        if time.time() < expires_at:
            return val
        _CACHE.pop(key, None)
    return None


def set_cached(key: str, val: Any, ttl_seconds: int = 30) -> None:
    """Store an item in the in-memory cache with an expiration window."""
    if len(_CACHE) > 5000:
        now = time.time()
        stale = [k for k, (exp, _) in _CACHE.items() if exp <= now]
        for k in stale:
            _CACHE.pop(k, None)
    _CACHE[key] = (time.time() + ttl_seconds, val)


def invalidate_cache(prefix: Optional[str] = None) -> None:
    """Invalidate all cache entries, or all entries matching a given prefix."""
    if prefix is None:
        _CACHE.clear()
        return
    keys = [k for k in _CACHE if k.startswith(prefix)]
    for k in keys:
        _CACHE.pop(k, None)
