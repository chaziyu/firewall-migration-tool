"""Session-scoped IPv4/IPv6/wildcard interval index backed by _ip_native."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
import threading
from typing import Any
import weakref

from fwmigrate.native_runtime import load_extension


class IPIntervalIndex:
    """Immutable session-scoped IPv4/IPv6/wildcard interval index backed by _ip_native."""

    __slots__ = ("_native", "_handle", "__weakref__")

    def __init__(self, native_module: Any, handle: Any) -> None:
        self._native = native_module
        self._handle = handle

    @classmethod
    def build(cls, records: Iterable[tuple[int, str]]) -> IPIntervalIndex:
        rec_list = records if isinstance(records, (list, tuple)) else list(records)
        native = load_extension("fwmigrate.analysis.objects._ip_native")
        if native is None or not hasattr(native, "build_ip_index"):
            raise ImportError(
                "Required native extension fwmigrate.analysis.objects._ip_native is unavailable."
            )
        return cls(native, native.build_ip_index(rec_list))

    def query_ip(self, address: str) -> list[int]:
        return self._native.query_ip(self._handle, address)

    def query_range(self, start: str, end: str) -> list[int]:
        return self._native.query_range(self._handle, start, end)

    def query_subnet(self, network: str) -> list[int]:
        return self._native.query_subnet(self._handle, network)

    def batch_match(self, queries: Sequence[str]) -> list[list[int]]:
        return self._native.batch_match(self._handle, queries)

    def memory_usage_bytes(self) -> int:
        return int(self._native.ip_index_memory_usage_bytes(self._handle))

    def __sizeof__(self) -> int:
        return super().__sizeof__() + self.memory_usage_bytes()


class WeakConfigObjectCache:
    """Thread-safe, leak-free cache keyed by config identity (for IP indexes and lookup tables)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[int, tuple[weakref.ref[Any], Any]] = {}

    def get_or_build(self, config: Any, builder: Callable[[], Any]) -> Any:
        key = id(config)
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0]() is config:
                return entry[1]
        value = builder()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0]() is config:
                return entry[1]

            def _cleanup(_ref: weakref.ref[Any], k: int = key) -> None:
                with self._lock:
                    cur = self._entries.get(k)
                    if cur is not None and cur[0] is _ref:
                        self._entries.pop(k, None)

            self._entries[key] = (weakref.ref(config, _cleanup), value)
            return value


def build_ip_index(records: Iterable[tuple[int, str]]) -> IPIntervalIndex:
    return IPIntervalIndex.build(records)


__all__ = ["IPIntervalIndex", "WeakConfigObjectCache", "build_ip_index"]
