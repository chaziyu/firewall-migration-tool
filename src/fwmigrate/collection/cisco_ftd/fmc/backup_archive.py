"""Bounded, local-only reader for observed FMC device backup archives.

This module catalogues archive groups/revisions, not active managed devices.
No archive member is extracted by its supplied pathname.
"""
from __future__ import annotations

import gzip
import re
import shutil
import tarfile
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Iterator

from fwmigrate.collection.contracts import CollectionError
from fwmigrate.collection.source_limits import FMC_ARCHIVE_BYTES
from .backup_manifest import MAX_MANIFEST_BYTES, running_config_references, select_manifest_candidate


_DEVICE = re.compile(
    r"^var/opt/CSCOpx/files/vms/archive/devfiles/([0-9]+)/PRIMARY/RUNNING/([0-9]+)(?:/(.*))?$"
)
_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class BackupLimits:
    archive_bytes: int = FMC_ARCHIVE_BYTES
    expanded_bytes: int = 8 * 1024**3
    entries: int = 100_000
    selected_bytes: int = 256 * 1024**2
    database_bytes: int = 128 * 1024**2
    cli_bytes: int = 32 * 1024**2


@dataclass(frozen=True)
class ArchiveMember:
    path: str
    size: int
    kind: str


@dataclass(frozen=True)
class ArchiveRevision:
    archive_id: str
    revision: str
    members: tuple[ArchiveMember, ...]
    deployment_verified: bool = False
    manifest_cli_candidate: str | None = None
    cli_candidates: tuple[str, ...] = ()
    cli_profiles: tuple[dict, ...] = ()
    snapshot_epoch_ms: int | None = None


@dataclass(frozen=True)
class OuterBackupIndex:
    """Validated seekable outer TAR member locations; no member payloads retained."""

    identity: tuple[int, int, int, int]
    entries: tuple[tuple[str, tarfile.TarInfo], ...] = field(repr=False)


@dataclass(frozen=True)
class BackupCatalog:
    revisions: tuple[ArchiveRevision, ...]
    archive_size: int
    file_identity: tuple[int, int, int, int] = field(repr=False)
    outer_index: OuterBackupIndex | None = field(default=None, repr=False, compare=False)

    @property
    def archive_group_count(self) -> int:
        return len({item.archive_id for item in self.revisions})

    def select(self, archive_id: str, revision: str) -> ArchiveRevision:
        for item in self.revisions:
            if (item.archive_id, item.revision) == (archive_id, revision):
                return item
        raise CollectionError("Unknown FMC archive group or revision.")


class BackupTarInfo(tarfile.TarInfo):
    """Reject oversized extended headers before tarfile reads their payload."""

    @classmethod
    def frombuf(cls, buf, encoding, errors):
        info = super().frombuf(buf, encoding, errors)
        if info.type == tarfile.GNUTYPE_SPARSE:
            raise CollectionError("FMC archive contains an unsupported sparse entry.")
        if info.type in {tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME,
                         tarfile.GNUTYPE_LONGLINK, tarfile.SOLARIS_XHDTYPE} and info.size > 1024**2:
            raise CollectionError("FMC archive contains an oversized extended header.")
        return info


class BoundedReader:
    """Limit actual bytes read from a decompression stream, including skipped members."""

    def __init__(self, source: BinaryIO, limit: int, checkpoint=None):
        self.checkpoint = checkpoint
        self.source = source
        self.limit = limit
        self.total = 0

    def read(self, size: int = -1) -> bytes:
        if self.checkpoint is not None:
            self.checkpoint()
        remaining = self.limit - self.total
        size = min(size, remaining + 1) if size >= 0 else min(_CHUNK, remaining + 1)
        data = self.source.read(size)
        self.total += len(data)
        if self.total > self.limit:
            raise CollectionError("FMC archive exceeds the expanded byte limit.")
        return data


class RetainedArtifacts:
    """Private workspace-owned bounded copies of validated revision members."""

    def __init__(self, directory: Path, byte_limit: int = 512 * 1024**2):
        self.directory = directory
        self.byte_limit = byte_limit
        self.bytes = 0
        self._paths: dict[str, Path] = {}
        self._identity = None

    def seal(self, identity):
        if self._identity is not None:
            raise CollectionError("FMC retained artifacts cannot be reused for another archive.")
        self._identity = identity

    def capture(self, member: ArchiveMember, stream: BinaryIO, limits: BackupLimits, *, prefix=b""):
        limit = (limits.database_bytes if member.kind == "companion_db" else
                 limits.cli_bytes if member.kind == "other" else
                 min(limits.selected_bytes, 16 * 1024**2) if member.kind == "vms_snapshot" else
                 limits.selected_bytes)
        if (self._identity is not None or member.path in self._paths or member.size > limit
                or self.bytes + member.size > self.byte_limit or len(prefix) > member.size):
            return None
        # Leave room for the selected revision's temporary databases.
        if shutil.disk_usage(self.directory).free < member.size + 384 * 1024**2:
            return None
        destination = self.directory / f"artifact-{len(self._paths)}.bin"
        with destination.open("xb") as output:
            output.write(prefix)
            copy_member(stream, output, member.size - len(prefix), limit)
        self._paths[member.path] = destination
        self.bytes += member.size
        return destination

    def lookup(self, wanted, identity):
        if self._identity != identity:
            return None
        result = {}
        for name, member in wanted.items():
            path = self._paths.get(name)
            if path is None or not path.is_file() or path.stat().st_size != member.size:
                return None
            result[member.kind] = path
        return result


def file_identity(path: Path) -> tuple[int, int, int, int]:
    info = path.stat()
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def safe_path(name: str) -> str:
    if name.startswith("./"):
        name = name[2:]
    if (not name or len(name) > 4096 or name.startswith("/") or "\\" in name or ":" in name
            or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise CollectionError("FMC archive contains an unsafe path.")
    parts = name.rstrip("/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise CollectionError("FMC archive contains an unsafe path.")
    return "/".join(parts)


def checked_members(archive: tarfile.TarFile, limits: BackupLimits) -> Iterator[tuple[str, tarfile.TarInfo]]:
    seen = set()
    declared = 0
    for count, member in enumerate(archive, 1):
        if count > limits.entries:
            raise CollectionError("FMC archive exceeds the entry limit.")
        name = safe_path(member.name)
        if name in seen:
            raise CollectionError("FMC archive contains duplicate entries.")
        seen.add(name)
        if not (member.isdir() or member.isreg()) or member.issparse():
            raise CollectionError("FMC archive contains an unsupported entry type.")
        if member.size < 0:
            raise CollectionError("FMC archive contains an invalid entry size.")
        declared += member.size
        if declared > limits.expanded_bytes:
            raise CollectionError("FMC archive exceeds the declared byte limit.")
        yield name, member


_OUTER_DEVICE = re.compile(r"var/tmp/[^/]+/0/vms/filebackup\.tar\.gz")
_OUTER_METADATA = re.compile(
    r"var/tmp/[^/]+/db\.(?:"
    r"sensor|device_policy_ref|active_device_policies|clustered_devices|"
    r"ng_policy_ref|de_policy_ref|domain_control_info|netmap_info|classification_new|"
    r"users|EOStore|auth_ldap_users|user_last_login|EOPermissions|"
    r"realm_info|user_identities|authentication_type_mapping|security_group|"
    r"EOGroup|EOGroupMap|sso|AD_Collectors|secondary_login|dbx_rua_user"
    r")\.dump\.gz"
)


def index_outer_backup(path: Path, limits: BackupLimits, *, checkpoint=None) -> OuterBackupIndex:
    """Validate the outer TAR once and keep only the relevant seekable members."""
    path = Path(path)
    try:
        identity = file_identity(path)
        if not path.is_file() or identity[2] > limits.archive_bytes:
            raise CollectionError("FMC backup is missing or exceeds the archive size limit.")
        entries = []
        with tarfile.open(path, "r:", tarinfo=BackupTarInfo, stream=True) as archive:
            for name, member in checked_members(archive, limits):
                if checkpoint is not None:
                    checkpoint()
                if member.isreg() and (_OUTER_DEVICE.fullmatch(name) or _OUTER_METADATA.fullmatch(name)):
                    entries.append((name, member))
        if file_identity(path) != identity:
            raise CollectionError("FMC backup changed during indexing.")
        return OuterBackupIndex(identity, tuple(entries))
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise CollectionError("FMC backup is unreadable or malformed.") from exc


@contextmanager
def outer_members(path, limits, outer_index=None):
    """Reuse validated outer TAR locations, or scan for standalone diagnostics."""
    path = Path(path)
    if outer_index is not None and file_identity(path) != outer_index.identity:
        raise CollectionError("FMC backup changed since indexing.")
    with tarfile.open(path, "r:", tarinfo=BackupTarInfo, stream=True) as archive:
        yield archive, (outer_index.entries if outer_index is not None else checked_members(archive, limits))
    if outer_index is not None and file_identity(path) != outer_index.identity:
        raise CollectionError("FMC backup changed during processing.")


@contextmanager
def device_archive(path: Path, limits: BackupLimits, *, checkpoint=None, outer_index=None):
    """Find the single observed filebackup.tar.gz and stream its contents."""
    try:
        if outer_index is None:
            outer_index = index_outer_backup(path, limits, checkpoint=checkpoint)
        with outer_members(path, limits, outer_index) as (outer, entries):
            candidates = [member for name, member in entries if _OUTER_DEVICE.fullmatch(name)]
            if len(candidates) > 1:
                raise CollectionError("FMC backup contains multiple device archives.")
            if not candidates:
                raise CollectionError("Unsupported FMC backup layout.")
            stream = outer.extractfile(candidates[0])
            if stream is None:
                raise CollectionError("FMC device archive is unavailable.")
            with stream, gzip.GzipFile(fileobj=stream) as compressed:
                bounded = BoundedReader(compressed, limits.expanded_bytes, checkpoint)
                with tarfile.open(fileobj=bounded, mode="r|", tarinfo=BackupTarInfo, stream=True) as nested:
                    yield nested
                # Validate gzip trailer and bound any bytes after the TAR end marker.
                while bounded.read(_CHUNK):
                    pass
    except (OSError, EOFError, tarfile.TarError) as exc:
        raise CollectionError("FMC backup is unreadable or malformed.") from exc


def member_kind(relative: str) -> str:
    if re.fullmatch(r"assoc/[0-9]+_[0-9]{13}_SNAPSHOT", relative):
        return "vms_snapshot"
    if relative == "assoc/policy.db":
        return "companion_db"
    if relative == "assoc/policy_deployment.tgz":
        return "deployment"
    if relative.endswith(".xml") and "__DEVICE_CONFIG__" in relative:
        return "device_manifest"
    if relative.endswith(".xml") and "__SNAPSHOT_INFO__" in relative:
        return "snapshot_manifest"
    if relative == "assoc/deployMetaData.json":
        return "deployment_metadata"
    return "other"


_CLI_SAMPLE_BYTES = 64 * 1024
_CLI_SAMPLE_BUDGET = 32 * 1024**2
_CLI_FAMILIES = (
    re.compile(r"^hostname\s+\S+", re.M),
    re.compile(r"^interface\s+\S+", re.M),
    re.compile(r"^object(?:-group)?\s+(?:network|service)\s+\S+", re.M),
    re.compile(r"^route\s+\S+", re.M),
    re.compile(r"^nat\s+\(", re.M),
    re.compile(r"^access-list\s+\S+", re.M),
    re.compile(r"^tunnel-group\s+\S+", re.M),
)


def eligible_cli_member(member: ArchiveMember, limits: BackupLimits) -> bool:
    return (member.kind == "other" and 0 < member.size <= limits.cli_bytes
            and not member.path.lower().endswith(
                (".xml", ".json", ".db", ".sqlite", ".tgz", ".gz", ".zip", ".pem", ".key", ".p12", ".crt", ".pkcs12")
            ))


def looks_like_cli(sample: bytes) -> bool:
    """Heuristic for manual selection only, not deployment or completeness proof."""
    if b"\x00" in sample:
        return False
    try:
        text = sample.decode("utf-8")
    except UnicodeError:
        return False
    if text.lstrip().startswith(("{", "[", "<")):
        return False
    return sum(bool(pattern.search(text)) for pattern in _CLI_FAMILIES) >= 2


def cli_sample_profile(sample: bytes, path: str) -> dict | None:
    if not looks_like_cli(sample):
        return None
    text = sample.decode("utf-8")
    names = set(re.findall(r"^hostname[ \t]+([A-Za-z0-9][A-Za-z0-9_.-]{0,127})[ \t]*\r?$", text, re.M | re.I))
    return {"path": path, "families": sum(bool(pattern.search(text)) for pattern in _CLI_FAMILIES),
            "hostname": next(iter(names)) if len(names) == 1 else None,
            "hostname_conflict": len(names) > 1,
            "full_filename_candidate": bool(re.fullmatch(r"[0-9]+_[0-9]+_KEY_FULL_cfg_", path.rsplit("/", 1)[-1]))}


def recommended_cli(revision: ArchiveRevision) -> tuple[str | None, str]:
    # A manifest match wins only when the member is also CLI-like. Otherwise
    # prefer a unique full-file candidate with several observed command families.
    profiles = [item for item in revision.cli_profiles if not item["hostname_conflict"]]
    if any(item["path"] == revision.manifest_cli_candidate for item in profiles):
        return revision.manifest_cli_candidate, "MANIFEST_CANDIDATE"
    hosts = {item["hostname"] for item in profiles if item["hostname"]}
    if len(hosts) > 1 or any(item["hostname_conflict"] for item in revision.cli_profiles):
        return None, "AMBIGUOUS"
    plausible = [item for item in profiles if item["families"] >= 3]
    full = [item for item in plausible if item["full_filename_candidate"]]
    if len(full) == 1:
        return full[0]["path"], "HEURISTIC_FULL_CANDIDATE"
    if len(plausible) == 1:
        return plausible[0]["path"], "HEURISTIC_CANDIDATE"
    return None, "AMBIGUOUS" if profiles else "UNAVAILABLE"


def _snapshot_epoch(members):
    values = set()
    for member in members:
        if member.kind in {"device_manifest", "snapshot_manifest"}:
            match = re.search(r"__(?:DEVICE_CONFIG|SNAPSHOT_INFO)__([0-9]{13})\.xml$", member.path)
            if match:
                stamp = int(match[1])
                if 946684800000 <= stamp <= 4102444800000:
                    values.add(stamp)
    return next(iter(values)) if len(values) == 1 else None


def index_backup(path: str | Path, limits: BackupLimits = BackupLimits(), *,
                 deployment_observer=None, progress=None, retained=None, checkpoint=None) -> BackupCatalog:
    path = Path(path)
    try:
        identity = file_identity(path)
        if retained is not None and (retained.bytes or retained._identity is not None):
            raise CollectionError("FMC archive indexing requires an empty artifact cache.")
        groups: dict[tuple[str, str], list[ArchiveMember]] = {}
        manifest_refs: dict[tuple[str, str], list[tuple[str, ...]]] = {}
        cli_candidates: dict[tuple[str, str], list[str]] = {}
        cli_profiles: dict[tuple[str, str], list[dict]] = {}
        sample_budget = _CLI_SAMPLE_BUDGET
        outer_index = index_outer_backup(path, limits, checkpoint=checkpoint)
        with device_archive(path, limits, checkpoint=checkpoint, outer_index=outer_index) as nested:
            for count, (name, member) in enumerate(checked_members(nested, limits), 1):
                if progress and count % 128 == 0:
                    progress("indexing", None)
                match = _DEVICE.fullmatch(name)
                if not match or not member.isreg() or not match[3]:
                    continue
                if len(match[1]) > 20 or len(match[2]) > 20:
                    raise CollectionError("FMC archive contains an unsupported numeric identifier.")
                key = (match[1], match[2])
                kind = member_kind(match[3])
                indexed = ArchiveMember(name, member.size, kind)
                groups.setdefault(key, []).append(indexed)
                if kind == "device_manifest":
                    refs = ()
                    if member.size <= MAX_MANIFEST_BYTES:
                        stream = nested.extractfile(member)
                        if stream is not None:
                            with stream:
                                refs = running_config_references(stream.read(MAX_MANIFEST_BYTES + 1))
                    manifest_refs.setdefault(key, []).append(refs)
                elif kind == "deployment" and (deployment_observer is not None or retained is not None):
                    stream = nested.extractfile(member)
                    if stream is not None:
                        with stream:
                            cached = retained.capture(indexed, stream, limits) if retained is not None else None
                            if deployment_observer is not None:
                                if cached is not None:
                                    with cached.open("rb") as handle:
                                        deployment_observer(key, indexed, handle)
                                else:
                                    deployment_observer(key, indexed, stream)
                elif kind in {"companion_db", "vms_snapshot"} and retained is not None:
                    stream = nested.extractfile(member)
                    if stream is not None:
                        with stream:
                            retained.capture(indexed, stream, limits)
                elif eligible_cli_member(indexed, limits) and sample_budget > 0:
                    stream = nested.extractfile(member)
                    if stream is not None:
                        with stream:
                            sample = stream.read(min(_CLI_SAMPLE_BYTES, sample_budget))
                            sample_budget -= len(sample)
                            profile = cli_sample_profile(sample, name)
                            if profile:
                                cli_candidates.setdefault(key, []).append(name)
                                cli_profiles.setdefault(key, []).append(profile)
                                if retained is not None:
                                    retained.capture(indexed, stream, limits, prefix=sample)
        if file_identity(path) != identity:
            raise CollectionError("FMC backup changed during indexing.")
        if not groups:
            raise CollectionError("FMC backup contains no recognized device revisions.")
        revisions = tuple(
            ArchiveRevision(
                device, revision, tuple(members),
                manifest_cli_candidate=select_manifest_candidate(
                    manifest_refs[(device, revision)][0],
                    f"var/opt/CSCOpx/files/vms/archive/devfiles/{device}/PRIMARY/RUNNING/{revision}/",
                    members,
                ) if len(manifest_refs.get((device, revision), ())) == 1 else None,
                cli_candidates=tuple(cli_candidates.get((device, revision), ())),
                cli_profiles=tuple(cli_profiles.get((device, revision), ())),
                snapshot_epoch_ms=_snapshot_epoch(members),
            )
            for (device, revision), members in sorted(
                groups.items(), key=lambda item: (int(item[0][0]), int(item[0][1]), item[0])
            )
        )
        if retained is not None:
            retained.seal(identity)
        return BackupCatalog(revisions, identity[2], identity, outer_index)
    except OSError as exc:
        raise CollectionError("FMC backup is unavailable.") from exc


def copy_member(source: BinaryIO, destination: BinaryIO, expected: int, limit: int) -> None:
    if expected > limit:
        raise CollectionError("FMC selected member exceeds its byte limit.")
    remaining = expected
    while remaining:
        chunk = source.read(min(_CHUNK, remaining))
        if not chunk:
            raise CollectionError("FMC archive member is truncated.")
        destination.write(chunk)
        remaining -= len(chunk)


@contextmanager
def selected_artifacts(path: str | Path, catalog: BackupCatalog, archive_id: str,
                       revision: str, workspace: Path, limits: BackupLimits = BackupLimits(), *,
                       cli_member: str | None = None, include_snapshot=False, retained=None, metrics=None, checkpoint=None):
    """Copy only selected structured artifacts to caller-owned private temporary storage.

    The caller owns cleanup; paths are generated internally, not from archive names.
    """
    path = Path(path)
    selected = catalog.select(archive_id, revision)
    wanted = {member.path: member for member in selected.members
              if member.kind in {"companion_db", "deployment"}}
    if cli_member is not None:
        candidates = [member for member in selected.members
                      if member.path == cli_member and member.kind == "other"]
        if len(candidates) != 1:
            raise CollectionError("Selected CLI member is not a candidate in this revision.")
        candidate = candidates[0]
        if not eligible_cli_member(candidate, limits):
            raise CollectionError("Selected CLI member is not an eligible text artifact.")
        wanted[candidate.path] = ArchiveMember(candidate.path, candidate.size, "lina_cli")
    if include_snapshot and selected.snapshot_epoch_ms:
        snapshots = [member for member in selected.members if member.kind == "vms_snapshot"]
        suffix = f"/assoc/{archive_id}_{selected.snapshot_epoch_ms}_SNAPSHOT"
        if (len(snapshots) == 1 and snapshots[0].path.endswith(suffix)
                and snapshots[0].size <= min(limits.selected_bytes, 16 * 1024**2)
                and snapshots[0].size + sum(m.size for m in wanted.values()) <= limits.selected_bytes):
            wanted[snapshots[0].path] = snapshots[0]
    total = sum(member.size for member in wanted.values())
    if total > limits.selected_bytes:
        raise CollectionError("FMC selected revision exceeds its storage limit.")
    result = {}
    try:
        if file_identity(path) != catalog.file_identity:
            raise CollectionError("FMC backup changed since indexing.")
        cached = retained.lookup(wanted, catalog.file_identity) if retained is not None else None
        if metrics is not None:
            metrics["artifact_cache_hit"] = cached is not None
            metrics["selected_member_bytes"] = total
        if cached is not None:
            yield cached
            if file_identity(path) != catalog.file_identity:
                raise CollectionError("FMC backup changed during selection.")
            return
        with device_archive(path, limits, checkpoint=checkpoint, outer_index=catalog.outer_index) as nested:
            for name, member in checked_members(nested, limits):
                if checkpoint is not None:
                    checkpoint()
                if name not in wanted:
                    continue
                expected = wanted[name]
                if member.size != expected.size or not member.isreg():
                    raise CollectionError("FMC selected member changed since indexing.")
                limit = (limits.database_bytes if expected.kind == "companion_db" else
                         limits.cli_bytes if expected.kind == "lina_cli" else limits.selected_bytes)
                destination = workspace / (expected.kind + ".bin")
                stream = nested.extractfile(member)
                if stream is None:
                    raise CollectionError("FMC selected member is unreadable.")
                with stream, destination.open("xb") as output:
                    copy_member(stream, output, member.size, limit)
                result[expected.kind] = destination
        if file_identity(path) != catalog.file_identity or len(result) != len(wanted):
            raise CollectionError("FMC backup changed during selection.")
        yield result
    except OSError as exc:
        raise CollectionError("FMC selected artifacts are unavailable.") from exc
