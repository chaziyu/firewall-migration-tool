"""Secure ZIP archive decryption, path validation, and native JSON extraction for FDM."""

import json
from pathlib import PurePosixPath
import stat
import zipfile

from ...contracts import CollectionError


def _validate_zip_entry(info):
    """Reject path traversal, absolute paths, drive letters, and symlinks."""
    name = info.filename
    if not name or "\\" in name or ":" in name or name.startswith("/"):
        raise CollectionError("FDM archive contains an unsafe entry path.")
    parts = PurePosixPath(name).parts
    if any(part in ("..", "") for part in parts):
        raise CollectionError("FDM archive contains a path traversal entry.")
    if stat.S_ISLNK(info.external_attr >> 16):
        raise CollectionError("FDM archive contains an unsupported symlink entry.")


def _parse_native_json(raw_bytes):
    """Parse native FDM JSON export content into metadata and ordered records."""
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CollectionError("FDM export archive contains malformed JSON configuration.") from exc

    if isinstance(parsed, list):
        metadata = {}
        records = []
        for item in parsed:
            if not isinstance(item, dict):
                raise CollectionError("FDM export JSON array contains a non-object record.")
            if item.get("type") == "metadata" and not metadata:
                metadata = dict(item)
            else:
                records.append(item)
        return metadata, records

    if isinstance(parsed, dict):
        metadata = parsed.get("metadata") if isinstance(parsed.get("metadata"), dict) else {}
        records = parsed.get("records") if isinstance(parsed.get("records"), list) else parsed.get("items")
        if isinstance(records, list):
            return metadata, [item for item in records if isinstance(item, dict)]
        return metadata, [parsed]

    raise CollectionError("FDM export JSON root must be an array or object.")


def process_export_archive(
    zip_path,
    *,
    encryption_key=None,
    max_extracted_bytes=250_000_000,
    max_entries=500,
):
    """Decrypt, validate, and extract native JSON records from an FDM export ZIP."""
    if not zipfile.is_zipfile(zip_path):
        raise CollectionError("FDM export archive is corrupted or not a valid ZIP.")

    pwd = encryption_key.encode("utf-8") if isinstance(encryption_key, str) and encryption_key else None
    total_extracted = 0
    entries_meta = []
    config_payload = None

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_entries:
                raise CollectionError("FDM export archive exceeds the maximum entry count.")

            declared_total = 0
            for info in infos:
                _validate_zip_entry(info)
                if info.is_dir():
                    continue
                declared_total += max(info.file_size, 0)
                if declared_total > max_extracted_bytes:
                    raise CollectionError("FDM export archive exceeds the decompressed size limit.")

            for info in infos:
                if info.is_dir():
                    continue
                with zf.open(info, "r", pwd=pwd) as member:
                    chunks = []
                    entry_bytes = 0
                    while True:
                        chunk = member.read(65536)
                        if not chunk:
                            break
                        entry_bytes += len(chunk)
                        total_extracted += len(chunk)
                        if total_extracted > max_extracted_bytes:
                            raise CollectionError("FDM export archive exceeds the decompressed size limit.")
                        chunks.append(chunk)
                raw = b"".join(chunks)
                entries_meta.append({"name": info.filename, "size": entry_bytes})
                if config_payload is None and info.filename.lower().endswith((".json", ".txt")):
                    config_payload = raw
    except CollectionError:
        raise
    except NotImplementedError as exc:
        raise CollectionError("FDM export archive uses an unsupported ZIP encryption method.") from exc
    except RuntimeError as exc:
        msg = str(exc).lower()
        if "password" in msg or "encrypted" in msg:
            raise CollectionError("FDM export archive decryption failed (invalid password).") from exc
        if "compression" in msg or "method" in msg:
            raise CollectionError("FDM export archive uses an unsupported ZIP method.") from exc
        raise CollectionError("FDM export archive extraction failed.") from exc
    except zipfile.BadZipFile as exc:
        raise CollectionError("FDM export archive is corrupted.") from exc

    if config_payload is None:
        raise CollectionError("FDM export archive did not contain a JSON configuration file.")

    metadata, records = _parse_native_json(config_payload)
    return {
        "metadata": metadata,
        "records": records,
        "entries": entries_meta,
        "extracted_bytes": total_extracted,
    }
