"""Session-scoped IPv4/IPv6/wildcard interval index with native C++17 acceleration and Python fallback."""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable, Sequence
import ipaddress
import sys
import threading
from typing import Any
import weakref

from fwmigrate.native_runtime import load_extension


def _py_parse_ip_spec(text: str) -> tuple[str, Any] | None:
    """Parse IPv4/IPv6 host, CIDR, space-netmask, range, or non-contiguous wildcard."""
    s = (text or "").strip()
    if not s:
        return None
    if "-" in s and ":" not in s:
        left, _, right = s.partition("-")
        try:
            a = int(ipaddress.IPv4Address(left.strip()))
            b = int(ipaddress.IPv4Address(right.strip()))
            return ("v4", (a, b) if a <= b else (b, a))
        except ValueError:
            pass
    if "-" in s and ":" in s:
        left, _, right = s.partition("-")
        try:
            a = int(ipaddress.IPv6Address(left.strip()))
            b = int(ipaddress.IPv6Address(right.strip()))
            return ("v6", (a, b) if a <= b else (b, a))
        except ValueError:
            pass
    if " " in s:
        parts = s.split()
        if len(parts) == 2:
            try:
                ip_int = int(ipaddress.IPv4Address(parts[0]))
                mask_int = int(ipaddress.IPv4Address(parts[1]))
                inv = (~mask_int) & 0xFFFFFFFF
                if mask_int == 0 or (inv & (inv + 1)) == 0:
                    netmask = mask_int
                elif (mask_int & (mask_int + 1)) == 0:
                    netmask = inv
                else:
                    return ("wc", (ip_int, mask_int))
                lo = ip_int & netmask
                hi = lo | ((~netmask) & 0xFFFFFFFF)
                return ("v4", (lo, hi))
            except ValueError:
                pass
    if "/" in s:
        left, _, right = s.partition("/")
        try:
            ip_int = int(ipaddress.IPv4Address(left.strip()))
            mask_int = int(ipaddress.IPv4Address(right.strip()))
            inv = (~mask_int) & 0xFFFFFFFF
            if mask_int == 0 or (inv & (inv + 1)) == 0:
                netmask = mask_int
            elif (mask_int & (mask_int + 1)) == 0:
                netmask = inv
            else:
                return ("wc", (ip_int, mask_int))
            lo = ip_int & netmask
            hi = lo | ((~netmask) & 0xFFFFFFFF)
            return ("v4", (lo, hi))
        except ValueError:
            pass
    try:
        net = ipaddress.ip_network(s, strict=False)
        kind = "v4" if net.version == 4 else "v6"
        return (kind, (int(net.network_address), int(net.broadcast_address)))
    except ValueError:
        return None


class _PyIPIndex:
    """Pure-Python sorted interval + max_hi fallback matching _ip_native."""

    __slots__ = ("_v4", "_v4_lo", "_v4_max", "_wc", "_v6", "_v6_lo", "_v6_max", "_bytes")

    def __init__(self, records: Sequence[tuple[int, str]]) -> None:
        v4: list[tuple[int, int, int]] = []
        wc: list[tuple[int, int, int]] = []
        v6: list[tuple[int, int, int]] = []
        for record_id, text in records:
            if not isinstance(text, str):
                continue
            parsed = _py_parse_ip_spec(text)
            if parsed is None:
                continue
            kind, val = parsed
            if kind == "v4":
                v4.append((val[0], val[1], int(record_id)))
            elif kind == "wc":
                wc.append((val[0], val[1], int(record_id)))
            else:
                v6.append((val[0], val[1], int(record_id)))
        v4.sort()
        v6.sort()
        self._v4 = v4
        self._v4_lo = [x[0] for x in v4]
        self._v4_max: list[int] = []
        cur4 = 0
        for i, (_, hi, _) in enumerate(v4):
            cur4 = hi if i == 0 or hi > cur4 else cur4
            self._v4_max.append(cur4)

        self._v6 = v6
        self._v6_lo = [x[0] for x in v6]
        self._v6_max: list[int] = []
        cur6 = 0
        for i, (_, hi, _) in enumerate(v6):
            cur6 = hi if i == 0 or hi > cur6 else cur6
            self._v6_max.append(cur6)

        self._wc = wc
        self._bytes = (
            sys.getsizeof(self)
            + len(v4) * 96
            + len(wc) * 80
            + len(v6) * 112
        )

    def _query_v4(self, q_lo: int, q_hi: int) -> list[int]:
        out: list[int] = []
        idx = bisect_right(self._v4_lo, q_hi)
        while idx > 0:
            idx -= 1
            if self._v4_max[idx] < q_lo:
                break
            lo, hi, rid = self._v4[idx]
            if hi >= q_lo:
                out.append(rid)
        for val, mask, rid in self._wc:
            if q_lo == q_hi:
                if (q_lo & mask) == (val & mask):
                    out.append(rid)
            else:
                diff = q_lo ^ q_hi
                varying = 0
                if diff:
                    varying = (1 << diff.bit_length()) - 1
                fixed = mask & ~varying
                if (q_lo & fixed) == (val & fixed):
                    out.append(rid)
        return sorted(set(out))

    def _query_v6(self, q_lo: int, q_hi: int) -> list[int]:
        out: list[int] = []
        idx = bisect_right(self._v6_lo, q_hi)
        while idx > 0:
            idx -= 1
            if self._v6_max[idx] < q_lo:
                break
            lo, hi, rid = self._v6[idx]
            if hi >= q_lo:
                out.append(rid)
        return sorted(set(out))

    def query_ip(self, query: str) -> list[int]:
        parsed = _py_parse_ip_spec(query)
        if parsed is None:
            return []
        kind, val = parsed
        if kind == "v4":
            return self._query_v4(val[0], val[1])
        if kind == "v6":
            return self._query_v6(val[0], val[1])
        return []

    def query_range(self, start: str, end: str) -> list[int]:
        return self.query_ip(f"{start}-{end}")

    def batch_match(self, queries: Sequence[str]) -> list[list[int]]:
        return [self.query_ip(q) for q in queries]

    def memory_usage_bytes(self) -> int:
        return self._bytes


class IPIntervalIndex:
    """Immutable session-scoped IPv4/IPv6/wildcard interval index."""

    __slots__ = ("_native", "_handle", "__weakref__")

    def __init__(self, native_module: Any | None, handle: Any) -> None:
        self._native = native_module
        self._handle = handle

    @classmethod
    def build(cls, records: Iterable[tuple[int, str]]) -> IPIntervalIndex:
        rec_list = records if isinstance(records, (list, tuple)) else list(records)
        native = load_extension("fwmigrate.source_reporting._ip_native")
        if native is not None and hasattr(native, "build_ip_index"):
            return cls(native, native.build_ip_index(rec_list))
        return cls(None, _PyIPIndex(rec_list))

    @property
    def is_native(self) -> bool:
        return self._native is not None

    def query_ip(self, address: str) -> list[int]:
        if self._native is not None:
            return self._native.query_ip(self._handle, address)
        return self._handle.query_ip(address)

    def query_range(self, start: str, end: str) -> list[int]:
        if self._native is not None:
            return self._native.query_range(self._handle, start, end)
        return self._handle.query_range(start, end)

    def query_subnet(self, network: str) -> list[int]:
        if self._native is not None:
            return self._native.query_subnet(self._handle, network)
        return self._handle.query_ip(network)

    def batch_match(self, queries: Sequence[str]) -> list[list[int]]:
        if self._native is not None:
            return self._native.batch_match(self._handle, queries)
        return self._handle.batch_match(queries)

    def memory_usage_bytes(self) -> int:
        if self._native is not None:
            return int(self._native.ip_index_memory_usage_bytes(self._handle))
        return int(self._handle.memory_usage_bytes())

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
