"""Bounded, read-only Gaia system backup reader (experimental R82 profile)."""

from __future__ import annotations

import gzip
import json
import tarfile
from typing import BinaryIO

from fwmigrate.collection.contracts import CollectedSource, CollectionError, CollectionPart, CollectionStatus
from fwmigrate.vendors.checkpoint.gaia import is_gaia_confd_initial, sanitize_gaia_confd_text

from .backup_sql import read_management_bundle

MAX_ARCHIVE_BYTES = 512 * 1024**2
MAX_EXPANDED_BYTES = 4 * 1024**3
MAX_MEMBERS = 100_000
MAX_INITIAL_BYTES = 8 * 1024**2
MAX_DUMP_BYTES = 512 * 1024**2
INITIAL = "config/db/initial"
DUMP = "var/log/mgmt_backup_dump_gaia.gz"


class _BoundedReader:
    def __init__(self, stream: BinaryIO, limit: int):
        self.stream = stream
        self.remaining = limit

    def read(self, size: int = -1) -> bytes:
        # Tar streaming normally requests small blocks. Never permit an
        # unbounded read of a hostile compressed input.
        size = self.remaining + 1 if size < 0 else min(size, self.remaining + 1)
        data = self.stream.read(size)
        self.remaining -= len(data)
        if self.remaining < 0:
            raise CollectionError("Check Point backup exceeds the expanded size limit.")
        return data


class _LimitedTarInfo(tarfile.TarInfo):
    # tarfile processes extension headers before yielding a member. Limit
    # those allocations too; sparse layouts are not required by this profile.
    def _proc_member(self, tar):
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise CollectionError("Sparse Check Point backup members are unsupported.")
        if self.type in (
            tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK
        ) and self.size > 1024**2:
            raise CollectionError("Check Point backup metadata exceeds the size limit.")
        return super()._proc_member(tar)


def _member_name(name: str) -> str:
    name = name.removeprefix("./")
    if (not name or name.startswith("/") or "\\" in name or ":" in name
            or ".." in name.split("/") or len(name) > 4096):
        raise CollectionError("Unsafe Check Point backup member path.")
    return name


def read_checkpoint_backup(stream: BinaryIO) -> CollectedSource:
    """Read only selected regular members; never extract, execute, or restore."""
    initial = None
    inventory = None
    mgmt_responses: list[dict] = []
    seen: set[str] = set()
    try:
        with gzip.GzipFile(fileobj=_BoundedReader(stream, MAX_ARCHIVE_BYTES)) as gzip_stream:
            bounded = _BoundedReader(gzip_stream, MAX_EXPANDED_BYTES)
            with tarfile.open(fileobj=bounded, mode="r|", tarinfo=_LimitedTarInfo) as archive:
                for number, member in enumerate(archive, 1):
                    if number > MAX_MEMBERS:
                        raise CollectionError("Check Point backup has too many members.")
                    name = _member_name(member.name)
                    if member.size < 0 or member.size > MAX_EXPANDED_BYTES or member.sparse is not None:
                        raise CollectionError("Unsupported Check Point backup member size or layout.")
                    if name not in (INITIAL, DUMP):
                        continue
                    if name in seen or not member.isfile():
                        raise CollectionError("Duplicate or non-regular Check Point configuration member.")
                    seen.add(name)
                    limit = MAX_INITIAL_BYTES if name == INITIAL else MAX_DUMP_BYTES
                    if not 0 < member.size <= limit:
                        raise CollectionError("Check Point configuration member exceeds the size limit.")
                    with archive.extractfile(member) as selected:
                        if name == INITIAL:
                            initial = selected.read(limit + 1).decode("utf-8", errors="strict")
                            if not is_gaia_confd_initial(initial):
                                raise CollectionError("Gaia initial configuration is not recognized.")
                            initial = sanitize_gaia_confd_text(initial)
                        else:
                            with gzip.GzipFile(fileobj=selected) as sql:
                                inventory, mgmt_responses = read_management_bundle(sql)
            # Verify the outer gzip trailer and account for trailing expansion.
            while bounded.read(64 * 1024):
                pass
    except (OSError, EOFError, UnicodeError, tarfile.TarError, ValueError, RecursionError) as exc:
        raise CollectionError("Invalid or unsupported Check Point backup.") from exc

    if initial is None:
        raise CollectionError("No recognized Gaia config/db/initial found in this backup.")

    responses = [{"command": "gaia/confd-initial", "data": {"confd_text": initial}}]
    if inventory is not None:
        responses.append({
            "command": "backup/management-inventory",
            "data": {"objects": inventory},
        })
    responses.extend(mgmt_responses)
    present_commands = {resp.get("command") for resp in mgmt_responses}
    tracked = ("show-objects", "show-access-rulebase", "show-nat-rulebase",
               "show-packages", "show-gateways-and-servers", "show-vpn-communities")
    manifest = {
        command: {
            "command": command,
            "status": "NOT_ATTEMPTED",
            "complete": False,
            "error_code": "BACKUP_SEMANTICS_UNVERIFIED",
            "error_message": (
                "Reconstructed from native backup CPM database; published/installed semantics are unverified."
                if command in present_commands
                else "Native backup candidate evidence is not a verified management policy export."
            ),
        }
        for command in tracked
    }
    bundle = {
        "format": "checkpoint-export-v1",
        "collection_scope": "native-backup-candidate",
        "responses": responses,
        "collection_completeness": manifest,
    }
    parts = [CollectionPart("gaia/confd-initial", "SUCCESS")]
    if inventory is not None:
        parts.append(CollectionPart("backup/management-inventory", "PARTIAL", False, len(inventory)))
    parts.append(CollectionPart("backup/management-semantics", "NOT_ATTEMPTED", False))
    return CollectedSource(
        "checkpoint", json.dumps(bundle, ensure_ascii=False, separators=(",", ":")),
        "checkpoint-backup.tgz", "native-backup", CollectionStatus.PARTIAL,
        metadata={"collection_scope": "native-backup-candidate"},
        parts=tuple(parts),
        warnings=(
            "Gaia configuration belongs to the backed-up appliance, not every managed gateway.",
            "Management inventory uses an unverified revision hypothesis; published/installed policy, ordering and object semantics are not established.",
        ),
    )
