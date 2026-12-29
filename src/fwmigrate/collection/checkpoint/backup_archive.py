"""Bounded, read-only Gaia system backup reader (experimental R82 profile)."""

from __future__ import annotations

from dataclasses import replace
import gzip
import json
import os
import stat
import struct
import tarfile
import tempfile
import zipfile
import zlib
from typing import BinaryIO

from fwmigrate.collection.contracts import CollectedSource, CollectionError, CollectionPart, CollectionStatus
from fwmigrate.vendors.checkpoint.gaia import is_gaia_confd_initial, sanitize_gaia_confd_text

from .backup_sql import read_management_bundle
from .backup_native_evidence import MAX_NATIVE_MEMBERS, NativeEvidence, native_member

from fwmigrate.collection.source_limits import CHECKPOINT_ARCHIVE_BYTES

MAX_ARCHIVE_BYTES = CHECKPOINT_ARCHIVE_BYTES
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


def _read_up_to(stream, size):
    chunks = []
    while size > 0:
        chunk = stream.read(size)
        if not chunk:
            break
        chunks.append(chunk)
        size -= len(chunk)
    return b"".join(chunks)


class _PrefixReader:
    def __init__(self, prefix: bytes, stream: BinaryIO):
        self.prefix, self.stream = prefix, stream

    def read(self, size: int = -1) -> bytes:
        if size < 0:
            size = len(self.prefix) + 64 * 1024
        head, self.prefix = self.prefix[:size], self.prefix[size:]
        if len(head) == size:
            return head
        return head + _read_up_to(self.stream, size - len(head))


def _read_selected(name, selected):
    if name == INITIAL:
        initial = selected.read(MAX_INITIAL_BYTES + 1).decode("utf-8", errors="strict")
        if len(initial.encode("utf-8")) > MAX_INITIAL_BYTES or not is_gaia_confd_initial(initial):
            raise CollectionError("Gaia initial configuration is not recognized.")
        return sanitize_gaia_confd_text(initial)
    with gzip.GzipFile(fileobj=selected) as sql:
        return read_management_bundle(sql)


def read_checkpoint_backup(stream: BinaryIO) -> CollectedSource:
    """Read a TGZ or ZIP container without restoring or extracting its members."""
    source, _bundle = _read_checkpoint_backup(stream, serialize=True)
    return source


def read_checkpoint_backup_bundle(stream: BinaryIO) -> tuple[CollectedSource, dict]:
    """Read a TGZ or ZIP container and return both metadata envelope and bundle dict."""
    return _read_checkpoint_backup(stream, serialize=False)


def _read_checkpoint_backup(stream: BinaryIO, *, serialize: bool) -> tuple[CollectedSource, dict]:
    """Read a TGZ or ZIP container in a single pass without restoring or extracting members."""
    try:
        prefix = _read_up_to(stream, 4)
        source = _PrefixReader(prefix, stream)
        if prefix == b"PK\x03\x04":
            if getattr(stream, "seekable", lambda: False)():
                stream.seek(0, 2)
                if stream.tell() > MAX_ARCHIVE_BYTES:
                    raise CollectionError("Check Point backup exceeds the archive size limit.")
                stream.seek(0)
                return _read_seekable_zip(stream, serialize=serialize)
            return _read_zip_backup(source, serialize=serialize)
        return _read_tar_backup(source, serialize=serialize)
    except (OSError, EOFError, UnicodeError, tarfile.TarError, ValueError, RecursionError, zipfile.BadZipFile) as exc:
        raise CollectionError("Invalid or unsupported Check Point backup.") from exc


def _check_zip_directory(stream):
    # Bound central-directory allocation before ZipFile reads it. ZIP64 and
    # multi-disk archives are outside this local backup profile.
    stream.seek(0, 2)
    size = stream.tell()
    stream.seek(max(0, size - 65557))
    tail = stream.read()
    pos = tail.rfind(b"PK\x05\x06")
    if pos < 0 or len(tail) - pos < 22:
        raise CollectionError("Invalid Check Point ZIP directory.")
    _, disk, directory_disk, disk_entries, entries, length, offset, comment = struct.unpack_from(
        "<4s4H2LH", tail, pos,
    )
    if (disk or directory_disk or disk_entries != entries or entries == 0xffff
            or entries > MAX_MEMBERS or length > 16 * 1024**2
            or pos + 22 + comment != len(tail) or offset + length > size):
        raise CollectionError("Unsupported Check Point ZIP directory.")
    stream.seek(0)


class _EncryptedZipSpool:
    """Seekable ZIP input backed by authenticated, temporary encrypted chunks."""

    _CHUNK = 64 * 1024
    _TAG = 16
    _CONTEXT = b"checkpoint-zip-spool-v1"

    def __init__(self, backing):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        self._cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        self._backing = backing
        self._pending = bytearray()
        self._size = self._blocks = self._position = 0
        self._cached_block = -1
        self._cached_data = b""
        self._sealed = False

    def _write_block(self, data):
        nonce = self._blocks.to_bytes(12, "big")
        self._backing.write(self._cipher.encrypt(nonce, data, self._CONTEXT))
        self._blocks += 1

    def append(self, data):
        if self._sealed:
            raise ValueError("ZIP spool is sealed.")
        self._size += len(data)
        self._pending.extend(data)
        while len(self._pending) >= self._CHUNK:
            self._write_block(bytes(self._pending[:self._CHUNK]))
            del self._pending[:self._CHUNK]

    def seal(self):
        if self._sealed:
            return
        if self._pending:
            self._write_block(bytes(self._pending))
            self._pending.clear()
        self._sealed = True

    def seekable(self):
        return True

    def tell(self):
        return self._position

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_CUR:
            offset += self._position
        elif whence == os.SEEK_END:
            offset += self._size
        elif whence != os.SEEK_SET:
            raise ValueError("Invalid ZIP spool seek.")
        if offset < 0:
            raise ValueError("Negative ZIP spool position.")
        self._position = offset
        return offset

    def read(self, size=-1):
        if not self._sealed:
            raise ValueError("ZIP spool is not sealed.")
        remaining = max(0, self._size - self._position)
        if size >= 0:
            remaining = min(remaining, size)
        result = bytearray()
        while remaining:
            block, offset = divmod(self._position, self._CHUNK)
            if block != self._cached_block:
                from cryptography.exceptions import InvalidTag

                length = min(self._CHUNK, self._size - block * self._CHUNK)
                self._backing.seek(block * (self._CHUNK + self._TAG))
                encrypted = self._backing.read(length + self._TAG)
                try:
                    self._cached_data = self._cipher.decrypt(
                        block.to_bytes(12, "big"), encrypted, self._CONTEXT,
                    )
                except InvalidTag as exc:
                    raise CollectionError("Check Point ZIP temporary storage failed integrity verification.") from exc
                self._cached_block = block
            count = min(remaining, len(self._cached_data) - offset)
            result.extend(self._cached_data[offset:offset + count])
            self._position += count
            remaining -= count
        return bytes(result)


def _read_zip_backup(stream, *, serialize: bool = True):
    # ZIP needs random access. The temporary file contains only encrypted chunks.
    with tempfile.TemporaryFile() as backing:
        spool = _EncryptedZipSpool(backing)
        bounded = _BoundedReader(stream, MAX_ARCHIVE_BYTES)
        while chunk := bounded.read(64 * 1024):
            spool.append(chunk)
        spool.seal()
        return _read_seekable_zip(spool, serialize=serialize)


def _read_seekable_zip(spool, *, serialize: bool = True):
    _check_zip_directory(spool)
    with zipfile.ZipFile(spool) as archive:
        selected = {}
        native = []
        evidence = NativeEvidence()
        native_count = 0
        nested = []
        expanded = 0
        root = None
        members = archive.infolist()
        if len(members) > MAX_MEMBERS:
            raise CollectionError("Check Point backup has too many members.")
        for member in members:
            name = _member_name(member.filename)
            expanded += member.file_size
            if expanded > MAX_EXPANDED_BYTES:
                raise CollectionError("Check Point backup exceeds the expanded size limit.")
            target = next((path for path in (INITIAL, DUMP)
                           if name == path or name.endswith("/" + path)), None)
            native_target = native_member(name)
            if target:
                prefix = name[:-len(target)]
                if target in selected or (root is not None and root != prefix):
                    raise CollectionError("Duplicate Check Point configuration member.")
                root = prefix
                selected[target] = member
            elif native_target:
                prefix, scope, kind = native_target
                native_count += 1
                if native_count <= MAX_NATIVE_MEMBERS:
                    native.append((prefix, scope, kind, member))
                else:
                    evidence.skip("size-or-member-limit")
            elif not member.is_dir() and name.lower().endswith((".tgz", ".tar.gz")):
                nested.append(member)
        if nested and (len(nested) != 1 or selected):
            raise CollectionError("Ambiguous Check Point ZIP backup.")
        if nested:
            member = nested[0]
            if (member.flag_bits & 1 or stat.S_ISLNK(member.external_attr >> 16)
                    or not 0 < member.file_size <= MAX_ARCHIVE_BYTES):
                raise CollectionError("Unsupported nested Check Point backup.")
            with archive.open(member) as selected_stream:
                source, bundle = _read_tar_backup(selected_stream, serialize=serialize)
                return replace(source, source_name="checkpoint-backup.zip"), bundle
        initial = inventory = None
        responses = []
        for name, member in selected.items():
            limit = MAX_INITIAL_BYTES if name == INITIAL else MAX_DUMP_BYTES
            if (member.is_dir() or member.flag_bits & 1 or stat.S_ISLNK(member.external_attr >> 16)
                    or not 0 < member.file_size <= limit):
                raise CollectionError("Unsupported Check Point configuration member.")
            with archive.open(member) as selected_stream:
                value = _read_selected(name, selected_stream)
                while selected_stream.read(64 * 1024):
                    pass
            if name == INITIAL:
                initial = value
            else:
                inventory, responses = value
        evidence.collect_object_candidates = inventory is None
        for prefix, scope, kind, member in native:
            if root is None or prefix != root:
                evidence.skip("unmatched-root")
                continue
            if member.is_dir() or member.flag_bits & 1 or stat.S_ISLNK(member.external_attr >> 16):
                evidence.skip("non-regular-or-encrypted")
                continue
            if member.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                evidence.skip("unsupported-compression")
                continue
            try:
                with archive.open(member) as selected_stream:
                    evidence.add(scope, kind, member.file_size, selected_stream)
            except (CollectionError, OSError, EOFError, RuntimeError, NotImplementedError,
                    zipfile.BadZipFile, zlib.error):
                evidence.skip("unreadable-member")
        source, bundle = _build_source(initial, inventory, responses, evidence, serialize=serialize)
        return replace(source, source_name="checkpoint-backup.zip"), bundle


def _read_tar_backup(stream: BinaryIO, *, collect_object_candidates=True, serialize: bool = True) -> tuple[CollectedSource, dict]:
    """Read only selected regular members; never extract, execute, or restore."""
    initial = None
    inventory = None
    mgmt_responses: list[dict] = []
    seen: set[str] = set()
    evidence = NativeEvidence(collect_object_candidates=collect_object_candidates)
    try:
        with gzip.GzipFile(fileobj=_BoundedReader(stream, MAX_ARCHIVE_BYTES)) as gzip_stream:
            bounded = _BoundedReader(gzip_stream, MAX_EXPANDED_BYTES)
            with tarfile.open(fileobj=bounded, mode="r|", tarinfo=_LimitedTarInfo, stream=True) as archive:
                for number, member in enumerate(archive, 1):
                    if number > MAX_MEMBERS:
                        raise CollectionError("Check Point backup has too many members.")
                    name = _member_name(member.name)
                    if member.size < 0 or member.size > MAX_EXPANDED_BYTES or member.sparse is not None:
                        raise CollectionError("Unsupported Check Point backup member size or layout.")
                    if native_target := native_member(name):
                        prefix, scope, kind = native_target
                        if prefix or not member.isfile():
                            evidence.skip("unmatched-root" if prefix else "non-regular-or-encrypted")
                            continue
                        with archive.extractfile(member) as selected:
                            evidence.add(scope, kind, member.size, selected)
                        continue
                    if name not in (INITIAL, DUMP):
                        continue
                    if name in seen or not member.isfile():
                        raise CollectionError("Duplicate or non-regular Check Point configuration member.")
                    seen.add(name)
                    limit = MAX_INITIAL_BYTES if name == INITIAL else MAX_DUMP_BYTES
                    if not 0 < member.size <= limit:
                        raise CollectionError("Check Point configuration member exceeds the size limit.")
                    with archive.extractfile(member) as selected:
                        value = _read_selected(name, selected)
                        if name == INITIAL:
                            initial = value
                        else:
                            inventory, mgmt_responses = value
                            evidence.collect_object_candidates = False
                            evidence.drop_object_candidates()
            # Verify the outer gzip trailer and account for trailing expansion.
            while bounded.read(64 * 1024):
                pass
    except (OSError, EOFError, UnicodeError, tarfile.TarError, ValueError, RecursionError) as exc:
        raise CollectionError("Invalid or unsupported Check Point backup.") from exc

    return _build_source(initial, inventory, mgmt_responses, evidence, serialize=serialize)


def _build_source(initial, inventory, mgmt_responses, evidence=None, *, serialize: bool = True) -> tuple[CollectedSource, dict]:
    if initial is None and inventory is None:
        raise CollectionError("No recognized Gaia configuration or management dump found in this backup.")
    native_records = evidence.records(
        inventory or (), mgmt_responses, include_object_candidates=inventory is None
    ) if evidence else []
    interface_counts = evidence.enrich_interfaces(mgmt_responses) if evidence else {}
    if interface_counts:
        native_records.append({
            "type": "backup-native-interface-coverage",
            "name": "Native interface candidate reconciliation",
            "counts": interface_counts,
            "semantics": "scoped-native-candidate-revision-unverified",
        })
    native_diagnostics = evidence.diagnostics() if evidence else {}

    responses = []
    if initial is not None:
        responses.append({"command": "gaia/confd-initial", "data": {"confd_text": initial}})
    if inventory is not None:
        responses.append({
            "command": "backup/management-inventory",
            "data": {"objects": inventory},
        })
    if native_records or native_diagnostics:
        records = list(native_records)
        if native_diagnostics:
            records.append({
                "type": "backup-native-evidence-diagnostics",
                "name": "Native backup evidence diagnostics",
                "skipped_members": native_diagnostics,
                "semantics": "unverified-native-structure",
            })
        responses.append({"command": "backup/native-evidence", "data": {"objects": records}})
    responses.extend(mgmt_responses)
    present_commands = {resp.get("command") for resp in mgmt_responses}
    if native_records or native_diagnostics:
        present_commands.add("backup/native-evidence")
    tracked = sorted(present_commands | {
        "show-objects", "show-access-rulebase", "show-nat-rulebase",
        "show-packages", "show-gateways-and-servers", "show-vpn-communities",
    })
    manifest = {
        command: {
            "command": command,
            # The bundle's command-status enum has no PARTIAL value. UNKNOWN
            # keeps structural evidence incomplete without inventing a status.
            "status": "UNKNOWN" if command == "backup/native-evidence" else "NOT_ATTEMPTED",
            "complete": False,
            "error_code": (
                "BACKUP_NATIVE_STRUCTURE_ONLY" if command == "backup/native-evidence"
                else "BACKUP_SEMANTICS_UNVERIFIED"
            ),
            "error_message": (
                "Native files provide structural and candidate interface evidence. Revisions and effective policy remain unverified."
                if command == "backup/native-evidence" else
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
    parts = [CollectionPart("gaia/confd-initial", "SUCCESS" if initial is not None else "NOT_ATTEMPTED",
                            initial is not None)]
    if inventory is not None:
        parts.append(CollectionPart("backup/management-inventory", "PARTIAL", False, len(inventory)))
    if native_records or native_diagnostics:
        parts.append(CollectionPart("backup/native-evidence", "PARTIAL", False, len(native_records)))
    parts.append(CollectionPart("backup/management-semantics", "NOT_ATTEMPTED", False))
    return CollectedSource(
        "checkpoint",
        json.dumps(bundle, ensure_ascii=False, separators=(",", ":")) if serialize else "",
        "checkpoint-backup.tgz", "native-backup", CollectionStatus.PARTIAL,
        metadata={"collection_scope": "native-backup-candidate"},
        parts=tuple(parts),
        warnings=(
            "Gaia configuration belongs to the backed-up appliance, not every managed gateway.",
            *(("Management inventory uses an unverified revision hypothesis; published/installed policy, ordering and object semantics are not established.",)
              if inventory is not None else ()),
            *(("Native file evidence includes structural counts and scoped interface candidates. UID overlap does not establish policy membership.",)
              if native_records else ()),
        ),
    ), bundle
