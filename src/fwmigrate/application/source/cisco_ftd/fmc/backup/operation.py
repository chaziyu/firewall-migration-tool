"""Short-lived owner-scoped progress and cooperative cancellation for FMC intake."""
from __future__ import annotations

import secrets
import threading
from time import monotonic

from fwmigrate.collection.contracts import CollectionError


class BackupOperation:
    def __init__(self, owner, progress=None):
        self.owner = owner
        self.progress = progress
        self.started = monotonic()
        self.cancelled = threading.Event()
        self.lock = threading.Lock()
        self.stage = "starting"
        self.fraction = None

    def check(self):
        if self.cancelled.is_set():
            raise CollectionError("FMC backup processing cancelled.")

    def update(self, stage, fraction=None):
        self.check()
        with self.lock:
            self.stage = stage
            self.fraction = fraction
        if self.progress is not None:
            self.progress(stage, fraction)

    def snapshot(self):
        with self.lock:
            return {"stage": self.stage, "fraction": self.fraction,
                    "elapsed_seconds": round(monotonic() - self.started, 2),
                    "cancelled": self.cancelled.is_set()}


class BackupOperations:
    def __init__(self):
        self.lock = threading.Lock()
        self.entries = {}

    def start(self, owner):
        with self.lock:
            for key, op in list(self.entries.items()):
                if monotonic() - op.started > 900:
                    op.cancelled.set()
                    del self.entries[key]
            if len(self.entries) >= 8 or any(op.owner == owner for op in self.entries.values()):
                raise CollectionError("An FMC backup operation is already active.")
            token = secrets.token_urlsafe(24)
            self.entries[token] = BackupOperation(owner)
            return token

    def get(self, owner, token):
        with self.lock:
            op = self.entries.get(token)
            if op is None or op.owner != owner:
                raise CollectionError("FMC operation expired or unavailable.")
            return op

    def finish(self, owner, token):
        with self.lock:
            op = self.entries.get(token)
            if op is not None and op.owner == owner:
                op.cancelled.set()
                del self.entries[token]
