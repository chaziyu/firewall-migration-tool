"""Read-only FMC REST collection into the existing FMC export format."""

import json
from dataclasses import asdict
from datetime import datetime, timezone

from fwmigrate.sanitization.secret_redaction import sanitize_source_attributes
from fwmigrate.vendors.cisco_ftd.fmc.rest.adapter import FMC_BUNDLE_FORMAT

from ....contracts import CollectedSource, CollectionError, CollectionPart
from .completeness import evaluate_collection, part_status
from .discovery import discover_domain_resources
from .endpoints import (
    COVERAGE_METADATA,
    DETAIL_FIELDS,
    DOMAIN_ADMINISTRATION,
    DOMAIN_OBJECTS,
    DOMAIN_POLICIES,
    ENDPOINT_CONTRACTS,
    POLICY_CHILDREN,
    detail_fields_for,
)
from .pagination import collect_pages, detail_is_complete, needs_detail
from .scope import collect_referenced_policy_ids, is_valid_resource_id, resolve_collection_scope
from .transport import (
    RateLimiter,
    authenticate,
    create_session,
    detect_server_version,
    get_with_retry,
    validate_fmc_options,
)


class CiscoFMCCollector:
    """Read-only Cisco FMC REST API collector."""

    vendor_id = "cisco_ftd"
    method = "https"
    fields = (
        {"name": "host", "label": "FMC HTTPS host", "type": "text", "required": True},
        {"name": "port", "label": "HTTPS port", "type": "number", "required": True, "default": 443},
        {"name": "username", "label": "Username", "type": "text", "required": True},
        {"name": "password", "label": "Password", "type": "password", "required": True},
        {"name": "domain", "label": "Domain name or UUID", "type": "text", "required": False},
    )
    _domain_objects = DOMAIN_OBJECTS
    _domain_policies = DOMAIN_POLICIES
    _domain_administration = DOMAIN_ADMINISTRATION
    _policy_children = POLICY_CHILDREN
    _detail_fields = DETAIL_FIELDS
    _endpoint_contracts = ENDPOINT_CONTRACTS

    def __init__(self, session_factory=None, rate_limit_rpm=None):
        self._session_factory = session_factory
        self._rate_limiter = RateLimiter(rate_limit_rpm) if rate_limit_rpm else None

    def validate_options(self, connection):
        return validate_fmc_options(connection)

    def _session(self, options, *, allow_unselected_domain=False):
        return create_session(
            options,
            session_factory=self._session_factory,
            authenticate_fn=self._authenticate,
            allow_unselected_domain=allow_unselected_domain,
        )

    @staticmethod
    def _authenticate(session, base, options, refresh=False):
        return authenticate(session, base, options, refresh=refresh)

    def _get(self, session, base, url):
        return get_with_retry(session, base, url, authenticate_fn=self._authenticate, rate_limiter=self._rate_limiter)

    def _pages(self, session, base, path, *, cache=None):
        return collect_pages(
            self._get,
            session,
            base,
            path,
            detail_fields=self._detail_fields,
            endpoint_contracts=self._endpoint_contracts,
            cache=cache,
        )

    @classmethod
    def _detail_fields_for(cls, path):
        return detail_fields_for(path, detail_fields=cls._detail_fields)

    @classmethod
    def _needs_detail(cls, path, item):
        return needs_detail(path, item, detail_fields=cls._detail_fields)

    @classmethod
    def _detail_is_complete(cls, path, item):
        return detail_is_complete(path, item, detail_fields=cls._detail_fields)

    def test_connection(self, options):
        session, base, _ = self._session(options)
        try:
            detect_server_version(session, base, get_fn=self._get)
        finally:
            session.close()

    def discover(self, options):
        """Discover accessible FMC domains, FMC version, and managed devices/policies."""
        session = None
        try:
            session, base, domain = self._session(options, allow_unselected_domain=True)
            domains = getattr(session, "_fmc_domains", [])
            version_info = detect_server_version(session, base, get_fn=self._get)
            result = {
                "management_mode": "fmc",
                "fmc_version": version_info["fmc_version"] if version_info else None,
                "domains": [{"uuid": d.get("uuid"), "name": d.get("name")} for d in domains if isinstance(d, dict)],
                "selected_domain": domain,
                "devices": [],
                "device_groups": [],
                "ha_pairs": [],
                "clusters": [],
                "policy_assignments": [],
                "warnings": [],
            }
            if domain is not None:
                resources = discover_domain_resources(self._get, session, base, domain["id"])
                result.update({
                    "devices": [{"id": d.get("id"), "name": d.get("name"), "type": d.get("type"), "model": d.get("model")}
                                for d in resources["devices"] if isinstance(d, dict)],
                    "device_groups": [{"id": g.get("id"), "name": g.get("name")}
                                      for g in resources["device_groups"] if isinstance(g, dict)],
                    "ha_pairs": [{"id": h.get("id"), "name": h.get("name")}
                                 for h in resources["ha_pairs"] if isinstance(h, dict)],
                    "clusters": [{"id": c.get("id"), "name": c.get("name")}
                                 for c in resources["clusters"] if isinstance(c, dict)],
                    "policy_assignments": resources["policy_assignments"],
                    "warnings": resources["warnings"],
                })
            return result
        except CollectionError:
            raise
        except Exception as exc:
            raise CollectionError("FMC discovery failed.") from exc
        finally:
            if session is not None:
                session.close()

    def _collect_deployment_state(self, session, base, prefix, device_ids, cache):
        """Query best-effort deployment status and pending-change evidence."""
        deployable, ok, _ = self._pages(session, base, prefix + "/deployment/deployabledevices", cache=cache)
        if not ok and not deployable:
            return "unknown", {"deployable_devices": [], "deployments": {}}
        target_set = set(device_ids or ())
        relevant = [
            item for item in deployable
            if isinstance(item, dict) and (not target_set or str(item.get("device", {}).get("id") or item.get("id") or "") in target_set)
        ]
        pending = "unknown"
        if relevant:
            if any(item.get("canBeDeployed") is True or item.get("upToDate") is False for item in relevant):
                pending = "yes"
            elif all(item.get("canBeDeployed") is False or item.get("upToDate") is True for item in relevant):
                pending = "no"
        deployments = {}
        for item in relevant[:5]:
            dev_id = str(item.get("device", {}).get("id") or item.get("id") or "")
            if is_valid_resource_id(dev_id):
                dep_items, dep_ok, _ = self._pages(
                    session, base, prefix + f"/deployment/deployabledevices/{dev_id}/deployments", cache=cache
                )
                if dep_ok or dep_items:
                    deployments[dev_id] = dep_items
        return pending, {"deployable_devices": relevant, "deployments": deployments}

    def collect(self, options):
        session = None
        collection_started = datetime.now(timezone.utc).isoformat()
        cache = {}
        try:
            session, base, domain = self._session(options)
            version_info = detect_server_version(session, base, get_fn=self._get)
            prefix = f'/api/fmc_config/v1/domain/{domain["id"]}'
            bundle = {
                "format": FMC_BUNDLE_FORMAT,
                "source": "fmc-rest-api",
                "management_mode": "fmc",
                "domain": domain,
                "objects": {},
                "access_policies": [],
                "nat_policies": [],
                "devices": [],
                "coverage": {},
            }
            if version_info:
                bundle["fmc_version"] = version_info["fmc_version"]
            parts = []

            # Device ownership is collected first; device child resources stay attached to each UUID.
            self._collect_family(session, base, prefix + "/devices/devicerecords", bundle, "devices", parts, cache=cache)
            discovered_devices = list(bundle["devices"])

            device_groups, ha_pairs, clusters = [], [], []
            dg_items, dg_ok, _ = self._pages(session, base, prefix + "/devicegroups/devicegrouprecords?expanded=true", cache=cache)
            if dg_ok or dg_items:
                device_groups = dg_items
            ha_items, ha_ok, _ = self._pages(session, base, prefix + "/devicehapairs/ftddevicehapairs?expanded=true", cache=cache)
            if ha_ok or ha_items:
                ha_pairs = ha_items
            cl_items, cl_ok, _ = self._pages(session, base, prefix + "/deviceclusters/ftddeviceclusters?expanded=true", cache=cache)
            if cl_ok or cl_items:
                clusters = cl_items

            self._collect_family(
                session, base, prefix + "/assignment/policyassignments?expanded=true",
                bundle["objects"], "policy_assignments", parts, cache=cache,
            )

            scope_plan = resolve_collection_scope(
                options,
                domain=domain,
                devices=discovered_devices,
                device_groups=device_groups,
                ha_pairs=ha_pairs,
                clusters=clusters,
                policy_assignments=bundle["objects"].get("policy_assignments", []),
            )
            if device_groups:
                bundle["objects"]["device_groups"] = device_groups
            if ha_pairs:
                bundle["objects"]["ha_pairs"] = ha_pairs
            if clusters:
                bundle["objects"]["clusters"] = clusters
            if scope_plan["type"] == "device":
                allowed_devices = set(scope_plan["expanded_device_ids"])
                bundle["devices"] = [d for d in discovered_devices if str(d.get("id", "")) in allowed_devices]

            for device in bundle["devices"]:
                device_id = str(device.get("id", ""))
                if not is_valid_resource_id(device_id):
                    parts.append(CollectionPart("device_resources/unknown", "FAILED", False))
                    continue
                device["resources"] = {}
                for key, suffix in (
                    ("ipv4_static_routes", f"devices/devicerecords/{device_id}/routing/ipv4staticroutes?expanded=true"),
                    ("ipv6_static_routes", f"devices/devicerecords/{device_id}/routing/ipv6staticroutes?expanded=true"),
                    ("ftd_interfaces", f"devices/devicerecords/{device_id}/ftdallinterfaces"),
                    ("virtual_tunnel_interfaces", f"devices/devicerecords/{device_id}/virtualtunnelinterfaces"),
                    ("dhcp_servers", f"devices/devicerecords/{device_id}/dhcp/dhcpserver"),
                    ("dhcp_relay_settings", f"devices/devicerecords/{device_id}/dhcp/dhcprelaysettings"),
                    ("ecmp_zones", f"devices/devicerecords/{device_id}/routing/ecmpzones?expanded=true"),
                    ("pbr_policies", f"devices/devicerecords/{device_id}/routing/policybasedroutes?expanded=true"),
                    ("virtual_routers", f"devices/devicerecords/{device_id}/routing/virtualrouters?expanded=true"),
                ):
                    self._collect_family(
                        session, base, prefix + "/" + suffix, device["resources"], key, parts,
                        f"device/{device_id}/{key}", cache=cache,
                    )
                for vr in device["resources"]["virtual_routers"]:
                    vr_id = str(vr.get("id", ""))
                    if not is_valid_resource_id(vr_id):
                        parts.append(CollectionPart(f"device/{device_id}/virtual_router/unknown", "FAILED", False))
                        continue
                    vr["resources"] = {}
                    for key, endpoint in (
                        ("ipv4_static_routes", "ipv4staticroutes"),
                        ("ipv6_static_routes", "ipv6staticroutes"),
                        ("pbr_policies", "policybasedroutes"),
                        ("ecmp_zones", "ecmpzones"),
                    ):
                        path = prefix + f"/devices/devicerecords/{device_id}/routing/virtualrouters/{vr_id}/{endpoint}?expanded=true"
                        self._collect_family(
                            session, base, path, vr["resources"], key, parts,
                            f"device/{device_id}/virtual_router/{vr_id}/{key}", cache=cache,
                        )

            for roots, target in (
                (self._domain_objects, bundle["objects"]),
                (self._domain_policies, bundle["objects"]),
                (self._domain_administration, bundle),
            ):
                for name, path in roots.items():
                    self._collect_family(session, base, prefix + "/" + path, target, name, parts, cache=cache)
            self._collect_family(
                session, base, prefix + "/devices/certificates?expanded=true", bundle["objects"],
                "device_certificates", parts, cache=cache,
            )
            self._collect_family(session, base, prefix + "/policy/accesspolicies?expanded=true", bundle, "access_policies", parts, cache=cache)
            self._collect_family(session, base, prefix + "/policy/ftdnatpolicies?expanded=true", bundle, "nat_policies", parts, cache=cache)

            if scope_plan["type"] == "device":
                assigned_access = scope_plan["assigned_access_policy_ids"]
                all_access_by_id = {str(p.get("id", "")): p for p in bundle["access_policies"] if is_valid_resource_id(p.get("id"))}
                scoped_access = []
                seen_acp_ids = set()
                queue = [pid for pid in assigned_access if pid in all_access_by_id]
                while queue:
                    pid = queue.pop(0)
                    if pid in seen_acp_ids:
                        continue
                    seen_acp_ids.add(pid)
                    policy = all_access_by_id[pid]
                    scoped_access.append(policy)
                    self._collect_family(
                        session, base, prefix + f"/policy/accesspolicies/{pid}/inheritancesettings?expanded=true",
                        policy, "inheritance_settings", parts, f"accesspolicies/{pid}/inheritance_settings", cache=cache,
                    )
                    for inh in policy.get("inheritance_settings", []):
                        if isinstance(inh, dict):
                            parent = inh.get("basePolicy") or inh.get("parentPolicy") or {}
                            parent_id = str(parent.get("id", "")) if isinstance(parent, dict) else ""
                            if is_valid_resource_id(parent_id) and parent_id in all_access_by_id and parent_id not in seen_acp_ids:
                                queue.append(parent_id)
                bundle["access_policies"] = scoped_access

                assigned_nat = scope_plan["assigned_nat_policy_ids"]
                bundle["nat_policies"] = [
                    p for p in bundle["nat_policies"] if str(p.get("id", "")) in assigned_nat
                ]

            for policy in bundle["access_policies"]:
                policy_id = str(policy.get("id", ""))
                if is_valid_resource_id(policy_id):
                    if "inheritance_settings" not in policy:
                        self._collect_family(
                            session, base, prefix + f"/policy/accesspolicies/{policy_id}/inheritancesettings?expanded=true",
                            policy, "inheritance_settings", parts, f"accesspolicies/{policy_id}/inheritance_settings", cache=cache,
                        )
                    self._collect_family(
                        session, base, prefix + f"/policy/accesspolicies/{policy_id}/loggingsettings?expanded=true",
                        policy, "logging_settings", parts, f"accesspolicies/{policy_id}/logging_settings", cache=cache,
                    )
                    self._collect_family(
                        session, base, prefix + f"/policy/accesspolicies/{policy_id}/securityintelligencepolicies?expanded=true",
                        policy, "security_intelligence", parts, f"accesspolicies/{policy_id}/security_intelligence", cache=cache,
                    )
                    self._collect_family(
                        session, base, prefix + f"/policy/accesspolicies/{policy_id}/defaultactions?expanded=true",
                        policy, "default_actions", parts, f"accesspolicies/{policy_id}/default_actions", cache=cache,
                    )
            for policy in bundle["access_policies"]:
                if not is_valid_resource_id(policy.get("id")):
                    parts.append(CollectionPart("access_rules", "FAILED", False))
                    continue
                self._collect_family(
                    session, base, prefix + f'/policy/accesspolicies/{policy["id"]}/accessrules?expanded=true',
                    policy, "rules", parts, f'access_rules/{policy["id"]}', cache=cache,
                )

            referenced_policy_ids = (
                collect_referenced_policy_ids(bundle["access_policies"]) | (scope_plan["assigned_other_policy_ids"] or set())
                if scope_plan["type"] == "device" else None
            )

            for family, (key, endpoint) in self._policy_children.items():
                for policy in bundle["objects"].get(family, []):
                    policy_id = str(policy.get("id", ""))
                    if not is_valid_resource_id(policy_id):
                        parts.append(CollectionPart(f"{family}_children/unknown", "FAILED", False))
                        continue
                    if referenced_policy_ids is not None and policy_id not in referenced_policy_ids:
                        continue
                    path_family = "ftds2svpns" if family == "s2svpns" else family
                    path = f"/policy/{path_family}/{policy_id}/{endpoint}"
                    self._collect_family(
                        session, base, prefix + path, policy, key, parts,
                        f"{family}/{policy_id}/{key}", cache=cache,
                    )
                    if family == "intrusionpolicies":
                        self._collect_family(
                            session, base, prefix + f"/policy/intrusionpolicies/{policy_id}/intrusionrules?expanded=true",
                            policy, "rules", parts, f"intrusionpolicies/{policy_id}/rules", cache=cache,
                        )
                        self._collect_family(
                            session, base,
                            prefix + f"/policy/intrusionpolicies/{policy_id}/intrusionrules?expanded=true&filter=overrides:true;ipspolicy:{policy_id}",
                            policy, "overrides", parts, f"intrusionpolicies/{policy_id}/overrides", cache=cache,
                        )
                    elif family == "dnspolicies":
                        self._collect_family(
                            session, base, prefix + f"/policy/dnspolicies/{policy_id}/blockdnsrules?expanded=true",
                            policy, "block_rules", parts, f"dnspolicies/{policy_id}/block_rules", cache=cache,
                        )
                    elif family == "s2svpns":
                        for sub_key, sub_endpoint in (("ike_settings", "ikesettings"), ("ipsec_settings", "ipsecsettings")):
                            self._collect_family(
                                session, base, prefix + f"/policy/ftds2svpns/{policy_id}/{sub_endpoint}?expanded=true",
                                policy, sub_key, parts, f"s2svpns/{policy_id}/{sub_key}", cache=cache,
                            )
                        self._collect_family(
                            session, base, prefix + f"/policy/ftds2svpns/{policy_id}/advancedsettings?expanded=true",
                            policy, "advanced_settings", parts, f"s2svpns/{policy_id}/advanced_settings", cache=cache,
                        )
                    elif family == "ravpns":
                        for sub_key, sub_endpoint in (
                            ("ipsec_advanced_settings", "ipsecadvancedsettings"),
                            ("ldap_attribute_maps", "ldapattributemaps"),
                            ("load_balance_settings", "loadbalancesettings"),
                            ("address_assignment_settings", "addressassignmentsettings"),
                            ("certificate_map_settings", "certificatemapsettings"),
                            ("secure_client_customization_settings", "secureclientcustomizationsettings"),
                            ("ipsec_crypto_maps", "ipseccryptomaps"),
                        ):
                            self._collect_family(
                                session, base, prefix + f"/policy/ravpns/{policy_id}/{sub_endpoint}?expanded=true",
                                policy, sub_key, parts, f"ravpns/{policy_id}/{sub_key}", cache=cache,
                            )
                    elif family == "networkanalysispolicies":
                        self._collect_family(
                            session, base, prefix + f"/policy/networkanalysispolicies/{policy_id}/inspectoroverrideconfigs?expanded=true",
                            policy, "inspectoroverrideconfigs", parts,
                            f"networkanalysispolicies/{policy_id}/inspectoroverrideconfigs", cache=cache,
                        )
                    elif family == "prefilterpolicies":
                        self._collect_family(
                            session, base, prefix + f"/policy/prefilterpolicies/{policy_id}/defaultactions?expanded=true",
                            policy, "default_actions", parts, f"prefilterpolicies/{policy_id}/default_actions", cache=cache,
                        )
            for policy in bundle["nat_policies"]:
                if not is_valid_resource_id(policy.get("id")):
                    parts.append(CollectionPart("nat_rules", "FAILED", False))
                    continue
                policy["manual_rules"] = []
                self._collect_family(
                    session, base, prefix + f'/policy/ftdnatpolicies/{policy["id"]}/manualnatrules?expanded=true',
                    policy, "manual_rules", parts, f'manual_rules/{policy["id"]}', cache=cache,
                )
                manual = policy.pop("manual_rules")

                def section_name(rule):
                    value = rule.get("section")
                    return value.casefold().replace("_", "") if isinstance(value, str) else None

                policy["manual_rules_before_auto"] = [rule for rule in manual if section_name(rule) == "beforeauto"]
                policy["manual_rules_after_auto"] = [rule for rule in manual if section_name(rule) == "afterauto"]
                policy["manual_rules"] = [rule for rule in manual if section_name(rule) not in {"beforeauto", "afterauto"}]
                self._collect_family(
                    session, base, prefix + f'/policy/ftdnatpolicies/{policy["id"]}/autonatrules?expanded=true',
                    policy, "auto_rules", parts, f'auto_rules/{policy["id"]}', cache=cache,
                )

            pending_changes, deployment_evidence = self._collect_deployment_state(
                session, base, prefix, scope_plan["expanded_device_ids"] or scope_plan["device_ids"], cache
            )
            bundle["coverage"] = dict(COVERAGE_METADATA)
            # Every request remains independently represented by its CollectionPart.
            status, manifest, warnings = evaluate_collection(parts)
            collection_finished = datetime.now(timezone.utc).isoformat()
            scope_summary = {
                "type": scope_plan["type"],
                "domain_id": scope_plan["domain_id"],
                "device_ids": scope_plan["device_ids"],
            }
            bundle["scope"] = scope_summary
            bundle["resource_manifest"] = manifest
            bundle["collection_evidence"] = {
                "management_mode": "fmc",
                "window_start": collection_started,
                "window_end": collection_finished,
                "scope": scope_summary,
                "configuration_state": "configured",
                "pending_changes": pending_changes,
                "collection_status": status.value,
                "deployment_evidence": deployment_evidence,
                **({"fmc_version": version_info["fmc_version"]} if version_info else {}),
            }
            bundle["collection"] = {
                "management_mode": "fmc",
                "status": status.value,
                "collection_status": status.value,
                "parts": [asdict(part) for part in parts],
                "window_start": collection_started,
                "window_end": collection_finished,
                "scope": scope_summary,
                "configuration_state": "configured",
                "pending_changes": pending_changes,
                **({"fmc_version": version_info["fmc_version"]} if version_info else {}),
            }
            safe = sanitize_source_attributes(bundle)
            metadata = {
                "domain": domain["name"],
                "management_mode": "fmc",
                "scope": scope_summary,
                "configuration_state": "configured",
                "pending_changes": pending_changes,
                "collection_status": status.value,
            }
            if version_info:
                metadata["fmc_version"] = version_info["fmc_version"]
            return CollectedSource(
                self.vendor_id,
                json.dumps(safe),
                "live-cisco-fmc.json",
                self.method,
                status,
                metadata,
                tuple(parts),
                warnings,
            )
        except CollectionError:
            raise
        except Exception as exc:
            raise CollectionError("FMC connection or collection failed.") from exc
        finally:
            if session is not None:
                session.close()

    def _collect_family(self, session, base, path, target, name, parts, part_name=None, *, cache=None):
        items, complete, failure_reason = self._pages(session, base, path, cache=cache)
        target[name] = items
        status = part_status(complete, items)
        parts.append(CollectionPart(part_name or name, status, complete, len(items), failure_reason))
