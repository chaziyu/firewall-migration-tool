"""Shared idle-TTL constants and pure deadline helpers for temporary sessions."""

from __future__ import annotations

SESSION_IDLE_TTL_SECONDS = 600.0
SESSION_TOUCH_INTERVAL_SECONDS = 60.0
SESSION_SWEEP_INTERVAL_SECONDS = 60.0


def refresh_expiry(now: float, ttl_seconds: float = SESSION_IDLE_TTL_SECONDS) -> float:
    """Return the updated monotonic expiry deadline for a live session."""
    return now + ttl_seconds


def is_expired(expires_at: float, now: float) -> bool:
    """Return True once the monotonic clock reaches or passes expires_at."""
    return now >= expires_at


__all__ = [
    "SESSION_IDLE_TTL_SECONDS",
    "SESSION_SWEEP_INTERVAL_SECONDS",
    "SESSION_TOUCH_INTERVAL_SECONDS",
    "is_expired",
    "refresh_expiry",
]
