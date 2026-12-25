"""Shared, read-only lifecycle catalog transport and last-known-good snapshot.

The four filenames and host are fixed; no device information enters a URL.
Browser JavaScript supplies same-origin bytes to the same Python validator.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from threading import Lock, RLock
from time import time
from urllib.request import Request, build_opener, HTTPRedirectHandler
import tempfile

NAMES = ("fortigate_lifecycle.json", "fortios_supported_models.json",
         "paloalto_lifecycle.json", "cisco_asa_lifecycle.json")
DIRECTORY = Path(__file__).resolve().parent / "lifecycle_data"
BASE = "https://firewall-migration-tool.23120943.workers.dev/lifecycle/"
MAX_CATALOG = 2 * 1024 * 1024
MAX_MANIFEST = 16 * 1024
MAX_CACHE = 12 * 1024 * 1024
TTL = 86400
RETRY = 300

_lock = RLock()
_refresh_lock = Lock()
_enabled = True
_browser = False
_online = False
_cache_path = None
_snapshot = None
_next_check = 0
_source = "bundled"


def _digest(raw):
    return sha256(raw).hexdigest()


def _date(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError("invalid catalog date")
    date.fromisoformat(value)
    return value


def _updated(name, data):
    return _date(data["verified_at"] if name == NAMES[1] else data["updated_at"])


def _version(entries):
    return _digest("".join(entries[name]["sha256"] for name in NAMES).encode("ascii"))


def manifest_for(raws):
    entries = {}
    for name in NAMES:
        raw = raws[name]
        if not 0 < len(raw) <= MAX_CATALOG:
            raise ValueError("invalid catalog size")
        data = json.loads(raw)
        entries[name] = {"sha256": _digest(raw), "bytes": len(raw), "updated_at": _updated(name, data)}
    return {"schema_version": 1, "version": _version(entries), "files": entries}


def validate_manifest(manifest):
    if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
        raise ValueError("unsupported lifecycle manifest")
    entries = manifest.get("files")
    if not isinstance(entries, dict) or set(entries) != set(NAMES):
        raise ValueError("invalid lifecycle file set")
    for entry in entries.values():
        if not isinstance(entry, dict) or not re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", ""))):
            raise ValueError("invalid lifecycle digest")
        if type(entry.get("bytes")) is not int or not 0 < entry["bytes"] <= MAX_CATALOG:
            raise ValueError("invalid lifecycle size")
        _date(entry.get("updated_at"))
    if manifest.get("version") != _version(entries):
        raise ValueError("invalid lifecycle version")
    return manifest


def validate_catalog(name, raw, entry):
    if len(raw) != entry["bytes"] or _digest(raw) != entry["sha256"]:
        raise ValueError("lifecycle integrity mismatch")
    data = json.loads(raw)
    if not isinstance(data, dict) or _updated(name, data) != entry["updated_at"]:
        raise ValueError("invalid lifecycle catalog date")
    if name == NAMES[1]:
        models = data.get("models")
        if not isinstance(models, list) or not models or not all(isinstance(v, str) and v for v in models):
            raise ValueError("invalid supported models")
        if not re.fullmatch(r"\d+\.\d+", str(data.get("firmware_branch", ""))):
            raise ValueError("invalid supported-model branch")
        return data
    from . import lifecycle as lc
    branches = data.get("branches")
    if not isinstance(branches, dict) or not branches:
        raise ValueError("empty lifecycle branches")
    if name in (NAMES[0], NAMES[2]):
        if data.get("schema_version") != 2 or not isinstance(data.get("models"), dict) or not data["models"]:
            raise ValueError("unsupported model catalog schema")
        for model, fields in data["models"].items():
            if not isinstance(model, str) or not isinstance(fields, dict):
                raise ValueError("invalid model record")
            for field in ("eoo", "lsed", "eos", "end_of_sale", "end_of_life"):
                if fields.get(field) is not None:
                    _date(fields[field])
            verification = fields.get("field_verification", {})
            if not isinstance(verification, dict):
                raise ValueError("invalid model verification")
    if name == NAMES[2] and not lc._valid_pa_catalog(data):
        raise ValueError("invalid PAN-OS catalog")
    for branch, fields in branches.items():
        if not re.fullmatch(r"\d+\.\d+", branch) or not isinstance(fields, dict):
            raise ValueError("invalid lifecycle branch")
        for field in ("release_date", "eoes", "eos", "latest_date", "standard_support_end", "extended_support_end",
                      "maintenance_end", "security_support_end", "end_of_sale"):
            if fields.get(field) is not None:
                _date(fields[field])
        latest = fields.get("latest")
        if latest is not None:
            if name == NAMES[3]:
                parsed_branch, version = lc._parse_asa_version(latest)
            else:
                version = lc._parse_panos_version_tuple(latest) if name == NAMES[2] else lc._parse_version_tuple(latest)
                parsed_branch = ".".join(map(str, version[:2])) if version else None
            if name == NAMES[0] and not lc._VERSION_RE.fullmatch(str(latest)):
                raise ValueError("invalid FortiOS release")
            if name == NAMES[3] and not lc._ASA_VERSION_RE.fullmatch(str(latest)):
                raise ValueError("invalid ASA release")
            if not version or parsed_branch != branch:
                raise ValueError("cross-branch lifecycle version")
    return data


def _bundled_raws():
    return {name: (DIRECTORY / name).read_bytes() for name in NAMES}


def _candidate(manifest, texts, *, previous=None):
    validate_manifest(manifest)
    raws = {}
    data = {}
    bundled = _bundled_raws()
    if not isinstance(texts, dict) or not set(texts).issubset(NAMES) or not all(isinstance(value, str) for value in texts.values()):
        raise ValueError("invalid lifecycle catalog payload")
    for name in NAMES:
        entry = manifest["files"][name]
        if name in texts:
            raw = texts[name].encode("utf-8")
        elif previous and previous["manifest"]["files"][name]["sha256"] == entry["sha256"]:
            raw = previous["texts"][name].encode("utf-8")
        else:
            raw = bundled[name]
        data[name] = validate_catalog(name, raw, entry)
        # Never replace newer bundled/last-known-good evidence with an older deployment.
        baseline = json.loads(bundled[name])
        baselines = [baseline]
        if previous:
            baselines.append(previous["data"][name])
        for old in baselines:
            if _updated(name, data[name]) < _updated(name, old):
                raise ValueError("older lifecycle catalog")
            for key in ("branches", "models"):
                if isinstance(old.get(key), dict) and not set(old[key]).issubset(data[name].get(key, {})):
                    raise ValueError("incomplete lifecycle catalog")
                if not isinstance(old.get(key), dict):
                    continue
                for identity, previous_fields in old[key].items():
                    current_fields = data[name][key][identity]
                    for field, status in previous_fields.get("field_verification", {}).items():
                        if status == "verified" and current_fields.get("field_verification", {}).get(field) != "verified":
                            raise ValueError("verified lifecycle evidence removed")
                    for field, provenance in previous_fields.get("field_provenance", {}).items():
                        if isinstance(provenance, dict) and provenance.get("verification_status") == "verified":
                            if current_fields.get("field_provenance", {}).get(field, {}).get("verification_status") != "verified":
                                raise ValueError("verified lifecycle provenance removed")
        raws[name] = raw.decode("utf-8")
    return {"manifest": manifest, "texts": raws, "data": data}


def reset(*, legacy=False):
    """Reset to bundled-only unless explicitly testing the retired collector."""
    global _enabled, _browser, _online, _cache_path, _snapshot, _next_check, _source
    with _lock:
        _enabled = not legacy
        _browser = _online = False
        _cache_path = _snapshot = None
        _next_check = 0
        _source = "bundled"


def configure(storage_dir=None, *, browser=False, online=True):
    global _enabled, _browser, _online, _cache_path, _snapshot, _next_check, _source
    reset()
    with _lock:
        _enabled, _browser, _online = True, browser, online
        _cache_path = Path(storage_dir) / "catalog-snapshot-v1.json" if storage_dir else None
        if _cache_path is None:
            return
        try:
            with _cache_path.open("rb") as stream:
                raw = stream.read(MAX_CACHE + 1)
            if len(raw) > MAX_CACHE:
                raise ValueError("oversized lifecycle cache")
            cached = json.loads(raw)
            candidate = _candidate(cached["manifest"], cached["texts"])
            checked = float(cached["checked_at"])
            if not 0 < checked <= time():
                raise ValueError("invalid lifecycle cache timestamp")
            candidate["checked_at"] = checked
            _snapshot = candidate
            _source = "cached"
            _next_check = checked + TTL
        except (OSError, ValueError, TypeError, KeyError, UnicodeError):
            pass


def enabled():
    return _enabled


def _allowed():
    return _online and not any(os.environ.get(key, "").strip().lower() in ("1", "true", "yes")
                               for key in ("DISABLE_ONLINE_CHECKS", "FWMIGRATE_DISABLE_ONLINE_CHECKS"))


def due():
    with _lock:
        return _enabled and _allowed() and time() >= _next_check


def read(name, bundled):
    with _lock:
        if _snapshot is None:
            return bundled, {"source_label": "Bundled catalog", "data_freshness": "offline",
                             "last_successful_update": None, "source_updates": {}}
        checked = _snapshot["checked_at"]
        stamp = datetime.fromtimestamp(checked, timezone.utc).isoformat()
        fresh = time() - checked < TTL
        return _snapshot["data"][name], {
            "source_label": "Online catalog" if _source == "online" else "Cached catalog",
            "data_freshness": ("fresh" if _source == "online" else "cached") if fresh else "stale",
            "last_successful_update": stamp,
            "source_updates": {"catalog": {"freshness": "fresh" if fresh else "stale", "last_success_at": stamp}},
        }


def missing(manifest):
    validate_manifest(manifest)
    with _lock:
        current = _snapshot["manifest"] if _snapshot else manifest_for(_bundled_raws())
        return [name for name in NAMES if current["files"][name]["sha256"] != manifest["files"][name]["sha256"]]


def _persist(candidate):
    if _cache_path is None:
        return
    raw = json.dumps({key: candidate[key] for key in ("manifest", "texts", "checked_at")}, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_CACHE:
        return
    temp = None
    try:
        _cache_path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp = tempfile.mkstemp(dir=_cache_path.parent, prefix=".catalog-", suffix=".tmp")
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
        os.replace(temp, _cache_path)
    except OSError:
        pass
    finally:
        if temp:
            Path(temp).unlink(missing_ok=True)


def accept(manifest, texts):
    global _snapshot, _next_check, _source
    with _lock:
        if not isinstance(texts, dict) or not set(texts).issubset(NAMES):
            raise ValueError("unexpected catalog file")
        candidate = _candidate(manifest, texts, previous=_snapshot)
        candidate["checked_at"] = time()
        _snapshot = candidate
        _source = "online"
        _next_check = candidate["checked_at"] + TTL
        _persist(candidate)


def failed():
    global _next_check, _source
    with _lock:
        _next_check = time() + RETRY
        _source = "cached" if _snapshot else "bundled"


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch(name, limit):
    if name not in (*NAMES, "manifest.json"):
        raise ValueError("unexpected catalog URL")
    request = Request(BASE + name, headers={"Accept": "application/json", "User-Agent": "FirewallMigrationTool"})
    with build_opener(_NoRedirect()).open(request, timeout=4) as response:
        raw = response.read(limit + 1)
    if not 0 < len(raw) <= limit:
        raise ValueError("invalid response size")
    return raw


def refresh():
    """Called only by explicit local lifecycle refresh; preview/export never fetch."""
    if _browser or not due():
        return
    # Serialize refresh requests, not reads: preview/export can use the last
    # complete snapshot while an explicit lifecycle GET downloads a candidate.
    with _refresh_lock:
        if not due():
            return
        try:
            manifest = json.loads(_fetch("manifest.json", MAX_MANIFEST))
            names = missing(manifest)
            def download(name):
                return name, _fetch(name, manifest["files"][name]["bytes"]).decode("utf-8")
            with ThreadPoolExecutor(max_workers=4) as pool:
                texts = dict(pool.map(download, names))
            accept(manifest, texts)
        except (OSError, ValueError, TypeError, KeyError, UnicodeError):
            failed()


def browser_plan(manifest_json):
    return json.dumps(missing(json.loads(manifest_json)))


def browser_accept(manifest_json, texts_json):
    accept(json.loads(manifest_json), json.loads(texts_json))
