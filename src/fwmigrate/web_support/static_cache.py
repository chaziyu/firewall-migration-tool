"""Cache policy for public frontend files shared by desktop and Flask serving."""

from __future__ import annotations

import re

_CONTENT_HASHED_NAME = re.compile(r"-[A-Za-z0-9_-]{8,}\.[^.]+$")
_IMMUTABLE = "public, max-age=31536000, immutable"
_REVALIDATE = "no-cache"


def static_cache_control(filename: str) -> str:
    """Cache only files whose basename contains a Vite-style content hash."""
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1]
    if _CONTENT_HASHED_NAME.search(basename):
        return _IMMUTABLE
    return _REVALIDATE
