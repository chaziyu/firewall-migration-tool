"""Session-owned checkpoints for verified, masked evidence reads."""

from bisect import bisect_right
from collections import OrderedDict
from dataclasses import dataclass, field
import threading

_MAX_FILES = 64
_MAX_CHECKPOINTS = 1024


@dataclass(frozen=True)
class EvidenceCheckpoint:
    line: int
    offset: int
    mask: str


@dataclass
class _FileCheckpoints:
    fingerprint: tuple
    points: dict = field(default_factory=lambda: {1: EvidenceCheckpoint(1, 0, "")})
    end: int | None = None
    blocked: int | None = None

    def nearest(self, line):
        keys = sorted(self.points)
        return self.points[keys[bisect_right(keys, line) - 1]]

    def remember(self, point):
        self.points[point.line] = point
        if len(self.points) > _MAX_CHECKPOINTS:
            del self.points[min(key for key in self.points if key != 1)]


class EvidenceCheckpoints:
    def __init__(self):
        self.lock = threading.RLock()
        self.files = OrderedDict()

    def source(self, name, stat):
        fingerprint = (stat.st_size, stat.st_mtime_ns)
        source = self.files.get(name)
        if source is None or source.fingerprint != fingerprint:
            source = _FileCheckpoints(fingerprint)
            self.files[name] = source
        self.files.move_to_end(name)
        while len(self.files) > _MAX_FILES:
            self.files.popitem(last=False)
        return source


_LOCK = threading.Lock()


def evidence_checkpoints(index):
    with _LOCK:
        cache = getattr(index, "_tsf_evidence_checkpoints", None)
        if cache is None:
            cache = EvidenceCheckpoints()
            index._tsf_evidence_checkpoints = cache
        return cache
