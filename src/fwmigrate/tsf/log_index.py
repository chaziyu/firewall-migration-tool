"""Bounded, session-owned checkpoints and authenticated scan cursors."""

from __future__ import annotations

import base64
from collections import OrderedDict
from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets
import threading

_KEY = secrets.token_bytes(32)
_LOCK = threading.Lock()
BLOCK_BYTES = 1024 * 1024
MAX_BLOCKS = 256
MAX_FILES = 64


@dataclass(frozen=True)
class Checkpoint:
    start: int
    line: int
    end: int
    next_line: int
    earliest: str
    latest: str
    unknown: int = 0

    def outside(self, start: str, end: str) -> bool:
        return bool((start or end) and (
            not self.earliest or (start and self.latest < start) or (end and self.earliest > end)
        ))


class SparseLogIndex:
    """Only fully observed blocks are admitted. Bounds do not assume sorted clocks."""

    def __init__(self):
        self.files = OrderedDict()
        self.lock = threading.Lock()

    def get(self, fingerprint, offset):
        with self.lock:
            blocks = self.files.get(fingerprint)
            if blocks is None:
                return None
            self.files.move_to_end(fingerprint)
            return blocks.get(offset)

    def put(self, fingerprint, block: Checkpoint):
        with self.lock:
            blocks = self.files.setdefault(fingerprint, OrderedDict())
            self.files.move_to_end(fingerprint)
            blocks[block.start] = block
            blocks.move_to_end(block.start)
            while len(blocks) > MAX_BLOCKS:
                blocks.popitem(last=False)
            while len(self.files) > MAX_FILES:
                self.files.popitem(last=False)

    def observed_range(self, path):
        with self.lock:
            blocks = [block for key, values in self.files.items() if key[0] == path for block in values.values()]
        stamps = [block for block in blocks if block.earliest]
        if not stamps:
            return None
        return {"first": min(block.earliest for block in stamps), "last": max(block.latest for block in stamps)}


def session_log_index(state) -> SparseLogIndex:
    with _LOCK:
        index = getattr(state, "_tsf_log_index", None)
        if index is None:
            index = SparseLogIndex()
            state._tsf_log_index = index
        return index


def _scope(state, filters) -> bytes:
    identity = [str(getattr(state, "session_id", "")), str(state.session_root), filters]
    return hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).digest()


def encode_cursor(state, filters, position) -> str:
    data = json.dumps(position, separators=(",", ":")).encode()
    signature = hmac.digest(_KEY, _scope(state, filters) + data, "sha256")
    return base64.urlsafe_b64encode(signature + data).decode().rstrip("=")


def decode_cursor(state, filters, token: str):
    if not isinstance(token, str) or len(token) > 512:
        raise ValueError("Invalid or expired search continuation.")
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
        signature, data = raw[:32], raw[32:]
        if not hmac.compare_digest(signature, hmac.digest(_KEY, _scope(state, filters) + data, "sha256")):
            raise ValueError
        position = json.loads(data)
        if not isinstance(position, list) or len(position) != 3 or any(type(x) is not int or x < 0 for x in position):
            raise ValueError
        return tuple(position)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise ValueError("Invalid or expired search continuation.") from exc


def encode_scan_cursor(state, scope, positions):
    data = json.dumps(positions, sort_keys=True, separators=(",", ":")).encode()
    signature = hmac.digest(_KEY, _scope(state, ["investigation", scope]) + data, "sha256")
    return base64.urlsafe_b64encode(signature + data).decode().rstrip("=")


def decode_scan_cursor(state, scope, token):
    if not isinstance(token, str) or len(token) > 65536:
        raise ValueError("Invalid or expired investigation continuation.")
    try:
        raw = base64.b64decode(token + "=" * (-len(token) % 4), altchars=b"-_", validate=True)
        signature, data = raw[:32], raw[32:]
        expected = hmac.digest(_KEY, _scope(state, ["investigation", scope]) + data, "sha256")
        if not hmac.compare_digest(signature, expected):
            raise ValueError
        positions = json.loads(data)
        if (not isinstance(positions, dict) or len(positions) > 24
                or any(not isinstance(k, str) or not isinstance(v, str) or len(v) > 512
                       for k, v in positions.items())):
            raise ValueError
        return positions
    except (ValueError, TypeError, UnicodeError) as exc:
        raise ValueError("Invalid or expired investigation continuation.") from exc
