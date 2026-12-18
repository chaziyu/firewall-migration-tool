"""Bounded, process-local workspace for a single experimental FMC backup.

Raw archive bytes exist only in a private temporary directory until selection,
explicit deletion, expiry or process shutdown. The selected analysis cannot
be resolved by ordinary source or migration endpoints.
"""
from __future__ import annotations

import hashlib
import secrets
import tempfile
import threading
from pathlib import Path

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.collection.contracts import CollectionError, CollectionStatus
from fwmigrate.collection.cisco_ftd.fmc.backup_archive import BackupLimits, index_backup

MAX_ARCHIVE_BYTES = BackupLimits().archive_bytes
_CHUNK = 1024 * 1024
_TTL_SECONDS = 900


class BackupWorkspace:
    def __init__(self, ttl_seconds=_TTL_SECONDS):
        self._lock = threading.RLock()
        self._ttl = ttl_seconds
        self._timer = None
        self._expiry_generation = 0
        self._directory = None
        self._owner = None
        self._token = None
        self._catalog = None
        self._digest = None
        self._entry = None

    def _clear(self):
        self._expiry_generation += 1
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._directory is not None:
            self._directory.cleanup()
            self._directory = None
        self._owner = self._token = self._catalog = self._digest = self._entry = None

    def clear(self):
        with self._lock:
            self._clear()

    def _expire(self, token, generation):
        with self._lock:
            if self._token == token and self._expiry_generation == generation:
                self._clear()

    def _refresh(self):
        if self._timer is not None:
            self._timer.cancel()
        self._expiry_generation += 1
        self._timer = threading.Timer(self._ttl, self._expire, args=(self._token, self._expiry_generation))
        self._timer.daemon = True
        self._timer.start()

    def _authorize(self, owner, token):
        if not owner or not isinstance(token, str) or owner != self._owner or token != self._token:
            raise CollectionError("FMC backup workspace expired or unavailable. Upload the backup again.")

    def stage(self, owner, stream, size):
        if not owner or not isinstance(size, int) or not 0 < size <= MAX_ARCHIVE_BYTES:
            raise CollectionError("FMC backup size is invalid or exceeds the archive limit.")
        with self._lock:
            if self._owner is not None and self._owner != owner:
                raise CollectionError("Another local FMC backup workspace is active.")
            self._clear()
            self._owner, self._token = owner, secrets.token_urlsafe(32)
            try:
                self._directory = tempfile.TemporaryDirectory(prefix="fwmigrate-fmc-upload-")
                path = Path(self._directory.name) / "source.tar"
                digest = hashlib.sha256()
                remaining = size
                with path.open("xb") as output:
                    while remaining:
                        chunk = stream.read(min(_CHUNK, remaining))
                        if not chunk:
                            raise CollectionError("FMC backup upload is truncated.")
                        output.write(chunk)
                        digest.update(chunk)
                        remaining -= len(chunk)
                self._digest = digest.hexdigest()
                self._catalog = index_backup(path)
                revisions = [{
                    "archive_id": item.archive_id,
                    "revision": item.revision,
                    "has_deployment": any(member.kind == "deployment" for member in item.members),
                    "has_manifest_candidate": bool(item.manifest_cli_candidate),
                    "deployment_verified": False,
                    "cli_candidates": list(item.cli_candidates),
                } for item in self._catalog.revisions]
                self._refresh()
                return {"backup_id": self._token, "revisions": revisions,
                        "archive_groups": self._catalog.archive_group_count}
            except BaseException:
                self._clear()
                raise

    def select(self, owner, token, archive_id, revision, cli_member=None):
        with self._lock:
            self._authorize(owner, token)
            if self._entry is not None:
                metadata = self._entry.analysis.config.source_metadata
                if ((metadata.get("archive_id"), metadata.get("revision")) != (archive_id, revision)
                        or (cli_member is not None and metadata.get("lina_evidence", {}).get("member") != cli_member)):
                    raise CollectionError("Upload the backup again to select another revision.")
                self._refresh()
                return self._entry
            if self._directory is None:
                raise CollectionError("FMC backup archive is unavailable.")
            selected = self._catalog.select(archive_id, revision)
            if cli_member is not None and cli_member not in selected.cli_candidates:
                raise CollectionError("Choose an indexed CLI candidate from the selected revision.")
            path = Path(self._directory.name) / "source.tar"
            try:
                from .fmc_backup import analyze_backup_revision

                analysis = analyze_backup_revision(path, self._catalog, archive_id, revision, cli_member=cli_member)
                digest = hashlib.sha256(
                    f"fmc-backup-v1:{self._digest}:{archive_id}:{revision}:{cli_member or selected.manifest_cli_candidate or ''}".encode()
                ).hexdigest()
                name = f"FMC backup {archive_id} revision {revision}"
                evidence = {"vendor": "cisco_ftd", "source_text": "", "source_name": name,
                            "format": "fmc-backup-session-v1", "backup_id": token,
                            "warnings": ["Archived configuration subset; deployment and completeness unverified."]}
                self._entry = AnalysisResult("cisco_ftd", digest, analysis, name,
                                             CollectionStatus.PARTIAL, evidence)
                self._directory.cleanup()
                self._directory = None
                self._catalog = None
                self._refresh()
                return self._entry
            except BaseException:
                self._clear()
                raise

    def analysis(self, owner, token):
        with self._lock:
            self._authorize(owner, token)
            if self._entry is None:
                raise CollectionError("Select an FMC backup revision first.")
            self._refresh()
            return self._entry

    def delete(self, owner, token):
        with self._lock:
            if owner and owner == self._owner and token == self._token:
                self._clear()
