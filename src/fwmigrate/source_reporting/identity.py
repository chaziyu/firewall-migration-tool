"""Evidence-backed Users & Auth projections for the source inspector."""

from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at

from collections import defaultdict
from datetime import datetime
from hashlib import sha256
from ipaddress import ip_network
from typing import Any

from fwmigrate.analysis.security.certificates import (
    certificate_validity,
    parse_panos_cert_time,
    public_certificate_metadata,
)
from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind
from fwmigrate.vendors.fortigate.relationships.references.resolver import resolve_scoped_reference
from fwmigrate.vendors.palo_alto.identity import source_identity
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity

from .address_presentation import address_object_id

_METHODS = {
    "password": "Local Password", "local-database": "Local Password",
    "ldap": "LDAP", "radius": "RADIUS", "tacacs": "TACACS+", "tacacs+": "TACACS+", "tacplus": "TACACS+",
    "saml": "SAML", "saml-idp": "SAML", "kerberos": "Kerberos",
    "certificate": "Certificate",
}
_FG_SERVERS = {
    "ldap_servers": ReferenceKind.LDAP_SERVER, "radius_servers": ReferenceKind.RADIUS_SERVER,
    "tacacs_servers": ReferenceKind.TACACS_SERVER, "saml_servers": ReferenceKind.SAML_SERVER,
}
_PAN_SECTIONS = {
    "local-user": "local_users", "local-user-group": "local_user_groups",
    "dynamic-user-group": "dynamic_user_groups", "administrator": "administrators",
    "admin-role": "admin_roles", "authentication-profile": "authentication_profiles",
    "authentication-sequence": "authentication_sequences", "certificate": "certificates",
    "ssl-tls-service-profile": "ssl_tls_service_profiles", "group-mapping": "group_mappings",
    "ldap-server-profile": "ldap_server_profiles", "radius-server-profile": "radius_server_profiles",
    "tacplus-server-profile": "tacplus_server_profiles", "kerberos-server-profile": "kerberos_server_profiles",
    "saml-idp-server-profile": "saml_idp_server_profiles", "mfa-server-profile": "mfa_server_profiles",
}


def _switch(value, *, inverse=False) -> str:
    if value is True or value in ("enable", "enabled", "yes"):
        return "Disabled" if inverse else "Enabled"
    if value is False or value in ("disable", "disabled", "no"):
        return "Enabled" if inverse else "Disabled"
    return "Unverified"


def _fg_mfa(item) -> str:
    method = item.two_factor
    if method == "fortitoken-cloud":
        cloud_method = item.two_factor_authentication
        return {"fortitoken": "FortiToken", "email": "Email", "sms": "SMS"}.get(cloud_method, "External")
    if method == "fortitoken" and item.fortitoken:
        return "FortiToken"
    if method in {"email", "sms"}:
        return method.upper() if method == "sms" else "Email"
    return "Disabled" if method == "disable" else "Unverified"


def _permission_summary(permissions) -> str:
    return ", ".join(f"{count} {level.lower()}" for level in ("Read / Write", "Read Only", "Denied", "Custom")
                     if (count := sum(p["configured_access"] == level for p in permissions))) or "Unverified"


def _fg_permissions(profile):
    fields = {"Network": "netgrp", "Firewall": "fwgrp", "System": "sysgrp", "Users": "authgrp",
              "Logs": "loggrp", "Security Profiles": "utmgrp", "VPN": "vpngrp", "WiFi": "wifi",
              "FortiView": "ftviewgrp", "Security Fabric": "secfabgrp", "WAN Optimization": "wanoptgrp"}
    labels = {"read": "Read Only", "read-write": "Read / Write", "none": "Denied", "custom": "Custom"}
    return [{"area": area, "configured_access": labels.get(value, value)}
            for area, field in fields.items() if (value := getattr(profile, field)) is not None]


def _trusted_hosts(admin):
    restrictions = set()
    has_open = False
    for host in (*admin.trusthosts, *admin.ip6_trusthosts):
        try:
            network = ip_network(host.strip().replace(" ", "/", 1), strict=False)
        except ValueError:
            continue
        if network.prefixlen:
            restrictions.add(str(network))
        else:
            has_open = True
    if restrictions:
        return ("Mixed" if has_open else "Restricted"), sorted(restrictions)
    return ("Unrestricted" if has_open else "Unverified"), []


class _IdentityProjection:
    def __init__(self, collections):
        self.sections: dict[str, list[dict[str, Any]]] = {}
        self.items = {}
        self.sources = defaultdict(set)
        self.targets = {}
        self.consumer_targets = {}
        for section, items in collections.items():
            patches = self.sections[section] = []
            for position, item in enumerate(items):
                object_id = "identity-" + sha256(f"{section}:{position}".encode()).hexdigest()[:32]
                patch = {"object_id": object_id, "identity_reference_coverage": "Partial"}
                self.items[id(item)] = patch
                self.targets[id(item)] = (section, object_id)
                patches.append(patch)

    def reference(self, owner, owner_section, name, field, status, target=None, *, owner_label=None, scope=None):
        owner_patch = self.items.get(id(owner))
        target_patch = self.items.get(id(target))
        if owner_patch is not None:
            target_section, target_id = self.targets.get(id(target), (None, None))
            owner_patch.setdefault("identity_dependencies", []).append({
                "configured_name": name, "reference_field": field, "resolution_status": status,
                "section": target_section, "object_id": target_id,
            })
        if target_patch is not None:
            owner_section, owner_id = self.consumer_targets.get(id(owner), self.targets.get(id(owner), (owner_section, None)))
            target_patch.setdefault("identity_consumers", []).append({
                "configured_name": owner_label or getattr(owner, "name", None) or owner_section,
                "reference_field": field, "scope": scope, "section": owner_section, "object_id": owner_id,
                "resolution_status": status,
            })
            owner_key = getattr(owner, "owner_identity", ()) or id(owner)
            self.sources[id(target)].add((owner_section, owner_key))

    def finish(self):
        for key, patch in self.items.items():
            patch["identity_reference_count"] = len(self.sources[key])
            patch["identity_reference_occurrences"] = len(patch.get("identity_consumers", ()))
            patch["identity_unresolved_count"] = sum(
                edge["resolution_status"] != "Resolved" for edge in patch.get("identity_dependencies", ())
            )
        return self.sections


def _fortigate(config, derived, version):
    collections = {section: collection_at(config, (COLLECTION_DOMAINS[field], field))
                   for section in (
        "local_users", "guest_users", "user_groups", "fortitokens", "administrators", "admin_profiles",
        "certificates", *tuple(_FG_SERVERS), "fsso_servers", "fsso_groups", "fsso_pollings",
        "user_settings", "password_policies",
    ) for field in ("fsso_polling_entries" if section == "fsso_pollings" else section,)}
    projection = _IdentityProjection(collections)
    index = derived.references

    def resolve(owner, section, name, field, kinds, scope=None, label=None):
        if not name:
            return "Unverified", None
        scope = scope or getattr(owner, "vdom", None) or "global"
        candidates = [resolve_scoped_reference(index, kind=kind, vdom=scope, name=name) for kind in kinds]
        found = [target for status, target in candidates if status == "Resolved"]
        status = "Ambiguous" if any(status == "Ambiguous" for status, _ in candidates) or len(found) > 1 else "Resolved" if found else "Missing from source"
        target = found[0] if status == "Resolved" else None
        projection.reference(owner, section, name, field, status, target, owner_label=label, scope=scope)
        return status, target

    def scoped_lookup(section, field, *, store=False):
        result = defaultdict(list)
        for item in collections[section]:
            key = (item.vdom or "global", getattr(item, field), item.store if store else None)
            result[key].append(item)
        return result

    tokens = scoped_lookup("fortitokens", "serial_number")
    certificates = scoped_lookup("certificates", "name", store=True)

    def scoped_edge(owner, section, scope, name, field, lookup, key_type=None):
        if not name:
            return
        matches = lookup.get((scope, name, key_type), ())
        status = "Resolved" if len(matches) == 1 else "Ambiguous" if matches else "Missing from source"
        projection.reference(owner, section, name, field, status, matches[0] if len(matches) == 1 else None, scope=scope)

    for account in config.identity.local_users:
        patch = projection.items[id(account)]
        method = account.type
        summary = _METHODS.get(method, "Unverified")
        for protocol, kind in (("ldap", ReferenceKind.LDAP_SERVER), ("radius", ReferenceKind.RADIUS_SERVER), ("tacacs", ReferenceKind.TACACS_SERVER)):
            ref = getattr(account, f"{protocol}_server")
            if ref:
                status, _ = resolve(account, "local_users", ref, f"{protocol}_server", (kind,))
                if method in (protocol, f"{protocol}+"):
                    summary += f" · {ref if status == 'Resolved' else 'Ambiguous' if status == 'Ambiguous' else 'Unresolved'}"
        scoped_edge(account, "local_users", account.vdom or "global", account.fortitoken, "fortitoken", tokens)
        status = _switch(account.status)
        if account.status is None and version == "7.4.6":
            status = "Enabled"
            patch["account_status_evidence"] = "FortiOS 7.4.6 default · config user local"
        patch.update(authentication_summary=summary, account_status=status, mfa_summary=_fg_mfa(account))
    for group in config.identity.user_groups:
        for name in group.members or ():
            resolve(group, "user_groups", name, "members", (ReferenceKind.LOCAL_USER, *_FG_SERVERS.values()))
        for match in group.matches:
            resolve(group, "user_groups", match.server_name, "remote group match", tuple(_FG_SERVERS.values()))
    policy_ids = defaultdict(list)
    for policy in config.firewall.firewall_policies:
        identity = address_object_id(("fortigate", policy.vdom, "firewall policy", policy.policy_id, 0))
        policy_ids[identity].append(policy)
    for identity, policies in policy_ids.items():
        if len(policies) == 1:
            projection.consumer_targets[id(policies[0])] = ("policies", identity)
    for policy in config.firewall.firewall_policies:
        for name in policy.groups or ():
            resolve(policy, "policies", name, "groups", (ReferenceKind.USER_GROUP,), label=policy.name or f"Policy {policy.policy_id}")
        for name in policy.users or ():
            resolve(policy, "policies", name, "users", (ReferenceKind.LOCAL_USER,), label=policy.name or f"Policy {policy.policy_id}")
    for settings in config.vpn.ssl_vpn_settings:
        scope = settings.vdom or "global"
        scoped_edge(settings, "ssl_vpn_settings", scope, settings.servercert, "servercert", certificates, "local")
        for rule in settings.authentication_rules:
            label = f"SSL VPN rule {rule.id}" if rule.id is not None else "SSL VPN rule"
            for name in rule.groups:
                resolve(rule, "ssl_vpn_settings", name, "groups", (ReferenceKind.USER_GROUP,), scope, label)
            for name in rule.users:
                resolve(rule, "ssl_vpn_settings", name, "users", (ReferenceKind.LOCAL_USER,), scope, label)
    for section, items, fields in (
        ("system_global", config.system.global_settings, (("admin_server_cert", "local"),)),
        ("ssl_ssh_profiles", config.security.ssl_ssh_profiles, (("caname", "ca"), ("server_cert", "local"))),
        ("saml_servers", config.identity.saml_servers, (("cert", "local"), ("idp_cert", "remote"))),
        ("vpn_tunnels", config.vpn.ipsec_phase1, (("certificate", "local"),)),
        ("user_settings", config.identity.user_settings, (("auth_cert", "local"), ("auth_ca_cert", "ca"))),
    ):
        for item in items:
            for field, store in fields:
                value = getattr(item, field)
                for name in value if isinstance(value, list) else (value,):
                    scoped_edge(item, section, getattr(item, "vdom", None) or "global", name, field, certificates, store)
    for profile in config.system.admin_profiles:
        permissions = _fg_permissions(profile)
        projection.items[id(profile)].update(configured_permissions=permissions, access_summary=_permission_summary(permissions))
    for admin in config.system.administrators:
        scope = admin.cli_vdom or "global"
        patch = projection.items[id(admin)]
        profile_status, profile = resolve(admin, "administrators", admin.accprofile, "accprofile", (ReferenceKind.ADMIN_PROFILE,), scope) if admin.accprofile not in {"super_admin", "super_admin_readonly"} else ("Built-in", None)
        group = derived.administrator_remote_groups.get((scope, admin.name))
        methods = set()
        if group and group.status == "resolved":
            _, target = resolve_scoped_reference(index, kind=ReferenceKind.USER_GROUP, vdom=group.resolved_vdom, name=group.resolved_name)
            projection.reference(admin, "administrators", admin.remote_group, "remote_group", "Resolved", target, scope=scope)
            if target:
                for match in target.matches:
                    for method, kind in (("LDAP", ReferenceKind.LDAP_SERVER), ("RADIUS", ReferenceKind.RADIUS_SERVER), ("TACACS+", ReferenceKind.TACACS_SERVER), ("SAML", ReferenceKind.SAML_SERVER)):
                        status, server = resolve_scoped_reference(index, kind=kind, vdom=group.resolved_vdom, name=match.server_name)
                        if status == "Resolved" and server is not None:
                            methods.add((method, match.server_name))
        elif admin.remote_group:
            projection.reference(admin, "administrators", admin.remote_group, "remote_group", group.status if group else "Unverified", scope=scope)
        if _switch(admin.remote_auth) == "Enabled":
            authentication = " · ".join(next(iter(methods))) if len(methods) == 1 else "Remote · Unverified"
        elif _switch(admin.peer_auth) == "Enabled":
            authentication = "Certificate"
        else:
            authentication = "Local" if _switch(admin.remote_auth) == "Disabled" or admin.password_configured else "Unverified"
        scoped_edge(admin, "administrators", scope, admin.fortitoken, "fortitoken", tokens)
        host_summary, hosts = _trusted_hosts(admin)
        patch.update(authentication_summary=authentication, mfa_summary=_fg_mfa(admin),
                     access_profile=admin.accprofile, access_profile_status=profile_status,
                     configured_permissions=_fg_permissions(profile) if profile else [],
                     trusted_hosts_summary=host_summary, configured_trusted_hosts=hosts)
    for token in config.identity.fortitokens:
        patch = projection.items[id(token)]
        patch["assigned_users"] = sorted({edge["configured_name"] for edge in patch.get("identity_consumers", ())})
    return projection.finish()


def _pan_method(profile):
    branches = profile.method or {}
    matches = [key for key in branches if key in _METHODS]
    if len(matches) != 1:
        return "Unverified", None, None
    method = matches[0]
    fields = branches[method]
    server = fields.get("server-profile") if isinstance(fields, dict) else None
    return _METHODS[method], method, server if isinstance(server, str) and server else None


def _pan_mfa_configuration(profile):
    fields = profile.multi_factor_auth or {}
    if "mfa-enable" not in fields:
        return "Not configured"
    return _switch(fields.get("mfa-enable"))


def _pan_mfa(profile):
    enabled = _pan_mfa_configuration(profile)
    return {"Enabled": "External", "Disabled": "Disabled"}.get(enabled, "Unverified")


def _palo_alto(config, relationships):
    from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
    collections = {section: get_panos_collection(config, section) for section in _PAN_SECTIONS.values()}
    for section in ("user_id_agents", "user_id_settings", "password_profiles", "password_complexities"):
        collections[section] = get_panos_collection(config, section)
    projection = _IdentityProjection(collections)
    scope_key = lambda scope: pan_scope_identity(scope) if scope is not None else None
    identities = defaultdict(list)
    locations = defaultdict(list)
    for family, section in _PAN_SECTIONS.items():
        for item in collections[section]:
            identities[source_identity(item)].append(item)
            locations[family, item.source_path, scope_key(item.scope), item.name].append(item)
    indexed_by_record_id = {
        item.source_record_id: item.model
        for item in (
            *relationships.reference_index.objects,
            *relationships.reference_index.source_objects,
        )
        if item.source_record_id is not None and item.model is not None
    }

    def target_at(family, path, scope, name):
        items = locations.get((family, path, scope_key(scope), name), ())
        return items[0] if len(items) == 1 else None

    # External consumers are not identity inventory rows. Link only the
    # exact policy identity already used by the policy report.
    policy_owners = defaultdict(list)
    for policy in config.firewall.security_rules:
        policy_owners[source_identity(policy)].append(policy)
    resolved = {}
    for ref in relationships.reference_resolutions:
        owner_items = identities.get(ref.owner_identity, ())
        owner = owner_items[0] if len(owner_items) == 1 else ref
        target = (
            indexed_by_record_id.get(ref.target_source_record_id)
            if ref.status == "RESOLVED" and ref.target_source_record_id is not None
            else None
        )
        if owner is ref and target is None:
            continue
        if owner is ref and ref.owner_family == "policy" and len(policy_owners.get(ref.owner_identity, ())) == 1:
            projection.consumer_targets[id(ref)] = ("policies", address_object_id(("palo_alto", "policy", *ref.owner_identity)))
        projection.reference(owner, _PAN_SECTIONS.get(ref.owner_family, ref.owner_family), ref.reference_name, ref.owner_field,
                             ref.status.replace("_", " ").title(), target, owner_label=ref.owner_name, scope=scope_key(ref.source_scope))
        if target is not None:
            resolved[id(owner), ref.owner_field] = target

    def pan_edge(owner, section, field, name, family):
        if not name:
            return "Unverified"
        index = relationships.reference_index
        hits = index.candidates(family, name, owner.scope) if index else ()
        if not hits and index:
            hits = index.source_candidates(family, name, owner.scope)
        target = target_at(family, hits[0].source_path, hits[0].scope, name) if len(hits) == 1 else None
        status = "Resolved" if target is not None else "Ambiguous" if len(hits) > 1 else "Unverified"
        projection.reference(owner, section, name, field, status, target, scope=scope_key(owner.scope))
        return status

    profiles = {}
    for profile in config.identity.authentication_profiles:
        label, method, server = _pan_method(profile)
        families = {"tacacs": "tacplus", "saml": "saml-idp"}
        if server and method:
            status = pan_edge(profile, "authentication_profiles", "server-profile", server, f"{families.get(method, method)}-server-profile")
            label = f"{label} · {server}" if status == "Resolved" else f"{label} · {status}"
        mfa = _pan_mfa(profile)
        mfa_profile = (profile.multi_factor_auth or {}).get("mfa-server-profile")
        if isinstance(mfa_profile, str):
            pan_edge(profile, "authentication_profiles", "mfa-server-profile", mfa_profile, "mfa-server-profile")
        profiles[id(profile)] = (label, mfa)
        projection.items[id(profile)].update(authentication_summary=label, auth_server_profile=server, mfa_summary=mfa,
                                             mfa_configuration=_pan_mfa_configuration(profile),
                                             mfa_server_profile=mfa_profile if isinstance(mfa_profile, str) else None)
    for sequence in config.identity.authentication_sequences:
        for name in sequence.authentication_profiles or ():
            pan_edge(sequence, "authentication_sequences", "authentication_profiles", name, "authentication-profile")
    for mapping in config.identity.group_mappings:
        pan_edge(mapping, "group_mappings", "server_profile", mapping.server_profile, "ldap-server-profile")
    for local in config.identity.local_users:
        projection.items[id(local)].update(authentication_summary="Local Password" if local.password_configured else "Unverified",
                                            account_status=_switch(local.disabled, inverse=True))
    for role in config.system.admin_roles:
        permissions = [{"area": setting.permission_path, "channel": setting.channel, "configured_access": setting.value or setting.setting}
                       for setting in role.permissions or ()]
        projection.items[id(role)].update(configured_permissions=permissions,
                                          access_summary=f"{len(permissions)} configured permissions" if permissions else "Unverified")
    for admin in config.system.administrators:
        role = resolved.get((id(admin), "custom_admin_role"))
        profile = resolved.get((id(admin), "authentication_profile"))
        label, mfa = profiles.get(id(profile), ("Authentication Profile · Unresolved" if admin.authentication_profile
                                               else "Local Password" if admin.password_configured else "Unverified", "Unverified"))
        projection.items[id(admin)].update(authentication_summary=label, mfa_summary=mfa,
                                          mfa_configuration=_pan_mfa_configuration(profile) if profile is not None else "Unverified",
                                          access_profile=admin.custom_admin_role or admin.built_in_role,
                                          access_profile_status="Resolved" if role else "Unverified" if admin.custom_admin_role else "Built-in" if admin.built_in_role else "Unverified",
                                          configured_permissions=projection.items[id(role)]["configured_permissions"] if role else [])
    return projection.finish()


def identity_projection(vendor, config, semantic_result, version=None):
    return _fortigate(config, semantic_result, version) if vendor == "fortigate" else _palo_alto(config, semantic_result)


def certificate_metadata(vendor, certificates):
    result = []
    for cert in certificates:
        fortigate = vendor == "fortigate"
        pem = cert.certificate if fortigate else cert.public_key
        metadata = public_certificate_metadata(pem) if pem else None
        if metadata is None and not fortigate:
            metadata = {"valid_from": parse_panos_cert_time(cert.not_valid_before),
                        "expires_at": parse_panos_cert_time(cert.not_valid_after)}
        metadata = dict(metadata or {})
        metadata.pop("issuer_common_name", None)
        metadata["certificate_type"] = cert.store.upper() if fortigate and cert.store == "ca" else (
            cert.store.title() if fortigate else "CA" if _switch(cert.ca) == "Enabled"
            else "Local" if cert.private_key_configured else "Unverified")
        result.append(metadata)
    return result


def apply_identity_projection(sections, projection):
    for section, patches in projection.items():
        rows = sections.get(section)
        if rows and len(rows) == len(patches):
            sections[section] = [
                {**row, **{key: value for key, value in patch.items()
                           if key not in {"identity_dependencies", "identity_consumers"}}}
                for row, patch in zip(rows, patches, strict=True)
            ]


def apply_certificate_metadata(rows, metadata, *, now: datetime, warning_days: int):
    for row, fields in zip(rows, metadata, strict=True):
        start, end = fields.get("valid_from"), fields.get("expires_at")
        days, status = certificate_validity(start, end, now=now, warning_days=warning_days)
        row.update({key: value for key, value in fields.items() if key not in {"valid_from", "expires_at"}})
        row.update(certificate_valid_from=start.isoformat() if start else None,
                   certificate_expiration=end.isoformat() if end else None,
                   certificate_days_remaining=days, certificate_status=status)
