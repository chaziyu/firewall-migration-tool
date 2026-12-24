"""Check Point collection snapshot and domain inventory helpers."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

from fwmigrate.vendors.checkpoint.models import (
    CollectionStatus as CPStatus,
    collection_status_is_success,
)



def _collector_version():
    try:
        return version("firewall-migration-tool")
    except PackageNotFoundError:
        return None


def _gaia_hostname(content):
    lines = [line.strip() for line in str(content).splitlines() if line.strip()]
    if len(lines) == 1:
        return lines[0].split(":", 1)[1].strip() if lines[0].lower().startswith("hostname:") else lines[0]
    return None


def _collection_stats(bundle):
    management = tuple(bundle.collection_completeness.values())
    gaia = tuple(bundle.gaia_responses)
    statuses = [item.status for item in management]
    statuses.extend(item.get("collection_status") for item in gaia)
    normalized = []
    for status in statuses:
        try:
            normalized.append(CPStatus(status))
        except (TypeError, ValueError):
            continue
    return {
        "successful": sum(collection_status_is_success(status) for status in normalized),
        "failed": sum(status in {
            CPStatus.API_ERROR, CPStatus.TRANSPORT_ERROR, CPStatus.ERROR, CPStatus.NOT_ATTEMPTED,
        } for status in normalized),
        "unsupported": sum(status == CPStatus.UNSUPPORTED_COMMAND for status in normalized),
        "permission_denied": sum(status == CPStatus.PERMISSION_DENIED for status in normalized),
    }


def _discovered_domains(bundle):
    return tuple(item.get("name") or item.get("uid") for item in _domain_inventory(bundle)
                 if item.get("name") or item.get("uid"))


def _domain_inventory(bundle):
    result = []
    for response in bundle.responses:
        if response.command != "show-domains":
            continue
        for item in response.data.get("objects", []):
            if not isinstance(item, dict):
                continue
            identity = item.get("uid") or item.get("name")
            if identity and all((entry.get("uid") or entry.get("name")) != identity for entry in result):
                result.append(item)
    return tuple(result)
