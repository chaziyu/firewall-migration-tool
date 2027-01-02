"""Project existing identity relationships into native PAN-OS worksheets."""

from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
from ...reporting.projections.collections import project_source_item
from .shared import _base, _reference_evidence, _text


def _references(edges):
    return _text(
        f"{edge['configured_name']} ({edge['reference_field']}) — {edge['resolution_status']}"
        + (f" [{edge['scope']}]" if edge.get("scope") else "")
        for edge in edges
    )


def identity_rows(context, section, family, fields):
    for item in get_panos_collection(context.config, section):
        projection = project_source_item(context.report_context, item)
        row = _base(context, item, family)
        row.update({header: _text(projection.get(attr)) for header, attr in fields.items()})
        if section in {"globalprotect_portals", "globalprotect_gateways"}:
            row["Reference Evidence"] = _reference_evidence(context, item, family)
            yield row
            continue
        evidence = context.identity_fields(item)
        if section in {"administrators", "local_users", "authentication_profiles"}:
            row.update({
                "Authentication": evidence.get("authentication_summary", "Unverified"),
                "MFA Configuration": evidence.get("mfa_configuration", "Unverified"),
                "Account Status": evidence.get("account_status", "Unverified"),
                "Access Profile": evidence.get("access_profile"),
                "Account Type": "Administrator" if section == "administrators" else "Local authentication user" if section == "local_users" else None,
                "Authentication Server Profile": evidence.get("auth_server_profile"),
                "MFA Server Profile": evidence.get("mfa_server_profile"),
            })
        row["Reference Evidence"] = _references(evidence.get("identity_dependencies", ()))
        row["Referenced By"] = _references(evidence.get("identity_consumers", ()))
        yield row
