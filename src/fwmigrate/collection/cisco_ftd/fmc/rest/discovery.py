"""Domain and device discovery helpers for Cisco FMC."""

import re

from ....contracts import CollectionError
from .endpoints import DETAIL_FIELDS, ENDPOINT_CONTRACTS
from .pagination import collect_pages


def select_domain(domains, requested_domain=None, *, allow_unselected=False):
    """Select and validate the target FMC domain from authenticated DOMAINS metadata."""
    if not isinstance(domains, list):
        domains = []
    if requested_domain:
        selected = next((item for item in domains if requested_domain in (item.get("uuid"), item.get("name"))), None)
    else:
        selected = domains[0] if len(domains) == 1 else None
    if selected is None:
        if allow_unselected:
            return None
        raise CollectionError("Select an FMC domain name or UUID.")
    if not re.fullmatch(r"[A-Za-z0-9_-]+", str(selected.get("uuid", ""))):
        raise CollectionError("FMC returned an invalid domain identifier.")
    return {"id": selected.get("uuid"), "name": selected.get("name")}


def discover_domain_resources(get_fn, session, base, domain_id, cache=None):
    """Discover managed devices, device groups, HA pairs, clusters, and policy assignments."""
    prefix = f"/api/fmc_config/v1/domain/{domain_id}"
    warnings = []

    devices, dev_ok, dev_reason = collect_pages(
        get_fn, session, base, prefix + "/devices/devicerecords?expanded=true",
        detail_fields=DETAIL_FIELDS, endpoint_contracts=ENDPOINT_CONTRACTS, cache=cache,
    )
    if not dev_ok:
        warnings.append(f"devices: {dev_reason or 'INCOMPLETE'}")

    def _optional_list(suffix, label):
        items, ok, reason = collect_pages(
            get_fn, session, base, prefix + suffix,
            detail_fields=DETAIL_FIELDS, endpoint_contracts=ENDPOINT_CONTRACTS, cache=cache,
        )
        if not ok and reason not in {"UNSUPPORTED_ENDPOINT", "PERMISSION_DENIED"}:
            warnings.append(f"{label}: {reason or 'INCOMPLETE'}")
        return items if ok or items else []

    device_groups = _optional_list("/devicegroups/devicegrouprecords?expanded=true", "device_groups")
    ha_pairs = _optional_list("/devicehapairs/ftddevicehapairs?expanded=true", "ha_pairs")
    clusters = _optional_list("/deviceclusters/ftddeviceclusters?expanded=true", "clusters")
    policy_assignments, assign_ok, assign_reason = collect_pages(
        get_fn, session, base, prefix + "/assignment/policyassignments?expanded=true",
        detail_fields=DETAIL_FIELDS, endpoint_contracts=ENDPOINT_CONTRACTS, cache=cache,
    )
    if not assign_ok:
        warnings.append(f"policy_assignments: {assign_reason or 'INCOMPLETE'}")

    return {
        "devices": devices,
        "device_groups": device_groups,
        "ha_pairs": ha_pairs,
        "clusters": clusters,
        "policy_assignments": policy_assignments,
        "warnings": warnings,
    }
