"""Check Point dependency UID resolution and Gaia SSH resource acquisition."""

from __future__ import annotations

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text, sanitize_source_attributes
from fwmigrate.vendors.checkpoint.gaia_commands import (
    GAIA_COMMAND_REGISTRY,
    is_gaia_command_supported,
)
from fwmigrate.vendors.checkpoint.models import (
    CheckPointResponse,
    CollectionStatus as CPStatus,
)

from ..contracts import CollectionError, CollectionPart
from .client import _classify_gaia_output
from .planning import inventory_object
from .snapshot import _gaia_hostname


def collect_known_uids(bundle):
    known = set()
    for response in bundle.responses:
        data = response.data if isinstance(response.data, dict) else {}
        for key in ("objects", "threat-layers", "objects-dictionary"):
            items = data.get(key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and item.get("uid"):
                        known.add(str(item["uid"]))
        obj = data.get("object")
        if isinstance(obj, dict) and obj.get("uid"):
            known.add(str(obj["uid"]))
    return known


def collect_referenced_uids(bundle):
    ref_fields = (
        "source", "destination", "service",
        "original-source", "original-destination", "original-service",
        "translated-source", "translated-destination", "translated-service",
        "protected-scope", "time", "vpn", "install-on",
    )
    referenced = []
    seen = set()
    for response in bundle.responses:
        if response.command not in {"show-access-rulebase", "show-nat-rulebase", "show-threat-rulebase", "show-https-rulebase"}:
            continue
        rulebase = response.data.get("rulebase", []) if isinstance(response.data, dict) else []
        stack = list(rulebase) if isinstance(rulebase, list) else []
        while stack:
            node = stack.pop()
            if not isinstance(node, dict):
                continue
            if isinstance(node.get("rulebase"), list):
                stack.extend(node["rulebase"])
            for field in ref_fields:
                val = node.get(field)
                items = val if isinstance(val, list) else [val]
                for item in items:
                    if isinstance(item, dict):
                        uid = item.get("uid")
                    elif isinstance(item, str) and item not in {"Any", "All_Internet", "Original", "None"} and ("-" in item or len(item) >= 8):
                        uid = item
                    else:
                        uid = None
                    if uid and uid not in seen:
                        seen.add(uid)
                        referenced.append(uid)
    return referenced


def resolve_missing_dependencies(session, base, bundle, options, parts):
    known = collect_known_uids(bundle)
    referenced = collect_referenced_uids(bundle)
    missing = [uid for uid in referenced if uid not in known]
    if not missing:
        return []
    unresolved = []
    resolved_objects = []
    for uid in missing[:200]:
        try:
            resp = session.post(base + "show-object", json={"uid": uid, "details-level": "full"}, timeout=(15, 60), allow_redirects=False)
            resp.raise_for_status()
            data = resp.json()
            obj = data.get("object") if isinstance(data, dict) else None
            if isinstance(obj, dict) and obj.get("uid"):
                resolved_objects.append(sanitize_source_attributes(obj))
                known.add(str(obj["uid"]))
            else:
                unresolved.append(uid)
        except Exception:
            unresolved.append(uid)
    if resolved_objects:
        bundle.responses.append(CheckPointResponse(
            command="show-object",
            data={"objects": resolved_objects},
            domain=bundle.selected_domain or bundle.domain_name or bundle.domain,
            domain_uid=bundle.selected_domain_uid or bundle.domain_uid,
            domain_name=bundle.domain_name,
            collection_status=CPStatus.SUCCESS_WITH_DATA,
            object_count=len(resolved_objects),
            scope_type="domain",
        ))
        parts.append(CollectionPart("show-object", CPStatus.SUCCESS_WITH_DATA.value, True, len(resolved_objects)))
    return unresolved


def collect_gaia(collector, options, bundle, parts):
    gateway = inventory_object(bundle, "show-gateways-and-servers", options.get("gateway"))
    if not gateway:
        collector._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Gaia collection requires a uniquely selected management gateway or cluster member.")
        return
    members = gateway.get("members", []) if isinstance(gateway, dict) else []
    raw_members = options.get("gaia_member")
    if isinstance(raw_members, (list, tuple)):
        requested_members = [str(m).strip() for m in raw_members if str(m).strip()]
    elif isinstance(raw_members, str) and "," in raw_members:
        requested_members = [part.strip() for part in raw_members.split(",") if part.strip()]
    elif raw_members:
        requested_members = [str(raw_members).strip()]
    else:
        requested_members = []

    if "cluster" in str(gateway.get("type", "")).casefold() and not requested_members:
        collector._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Select a cluster member before collecting Gaia configuration.")
        return

    if not requested_members:
        targets = [(None, gateway.get("name") or options.get("gateway"), options["gaia_host"])]
    else:
        targets = []
        for member_id in requested_members:
            selected_member = next((item for item in members if isinstance(item, dict)
                                    and member_id in {item.get("uid"), item.get("name")}), None)
            if selected_member is None:
                member_opts = dict(options, gaia_member=member_id)
                collector._record_gaia_identity_failure(bundle, parts, member_opts, CPStatus.NOT_ATTEMPTED, "Selected Gaia member is not a documented member of the management cluster.")
                continue
            member_host = (
                (selected_member.get("ipv4-address") or selected_member.get("ipaddr") or selected_member.get("main-ip-address"))
                if len(requested_members) > 1
                else None
            ) or options["gaia_host"]
            targets.append((member_id, selected_member.get("name") or member_id, member_host))

    for member_id, target, ssh_host in targets:
        member_opts = dict(options, gaia_member=member_id, gaia_host=ssh_host)
        collector._collect_single_gaia_target(member_opts, gateway, target, bundle, parts)


def collect_single_gaia_target(collector, options, gateway, target, bundle, parts):
    if not target:
        collector._record_gaia_identity_failure(bundle, parts, options, CPStatus.NOT_ATTEMPTED, "Selected management device has no verified hostname identity.")
        return
    connection = None
    try:
        conn_kwargs = {
            "device_type": "checkpoint_gaia",
            "host": options["gaia_host"],
            "port": options["gaia_port"],
            "username": options["gaia_username"],
            "conn_timeout": 15,
            "auth_timeout": 15,
            "banner_timeout": 15,
            "ssh_strict": True,
            "system_host_keys": True,
        }
        if options.get("gaia_key_file"):
            conn_kwargs["use_keys"] = True
            conn_kwargs["key_file"] = options["gaia_key_file"]
        if options.get("gaia_password"):
            conn_kwargs["password"] = options["gaia_password"]
        connection = collector.gaia_connection_factory(**conn_kwargs)
    except Exception:
        bundle.gaia_responses.append({
            "command": "gaia/show-configuration",
            "data": {"cli_text": ""},
            "gateway": target,
            "gateway_uid": gateway.get("uid"),
            "cluster_member": options.get("gaia_member"),
            "evidence_class": "config",
            "collection_status": CPStatus.TRANSPORT_ERROR.value,
            "error": "Gaia SSH collection failed.",
        })
        parts.append(CollectionPart("gaia/show-configuration", CPStatus.TRANSPORT_ERROR.value, False))
        return

    try:
        try:
            identity_text = connection.send_command("show hostname", read_timeout=30)
            if len(identity_text.encode("utf-8")) > 100_000:
                raise CollectionError("Gaia identity output exceeds the size limit.")
            safe_identity = sanitize_raw_text(identity_text)
            actual = _gaia_hostname(safe_identity)
        except Exception:
            collector._record_gaia_identity_failure(bundle, parts, options, CPStatus.TRANSPORT_ERROR, "Gaia device identity could not be verified.")
            return
        if not actual or actual.casefold() != target.casefold():
            bundle.gaia_responses.append({
                "command": "gaia/identity",
                "data": {"command_output": safe_identity},
                "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
                "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
                "domain_name": bundle.domain_name,
                "gateway": options.get("gateway"),
                "gateway_uid": gateway.get("uid"),
                "cluster_member": options.get("gaia_member"),
                "scope_type": "gateway",
                "evidence_class": "operational",
                "collection_status": CPStatus.API_ERROR.value,
                "error": "Gaia identity did not match the selected management device.",
            })
            parts.append(CollectionPart("gaia/identity", CPStatus.API_ERROR.value, False))
            return
        options = dict(
            options,
            _verified_gaia_gateway=target,
            _verified_gateway_uid=gateway.get("uid"),
            _verified_cluster_member=options.get("gaia_member"),
        )
        gaia_version = None
        version_spec = GAIA_COMMAND_REGISTRY.get("gaia/show-version-product")
        if version_spec:
            collector._collect_gaia_command(
                connection, version_spec.source_command, version_spec.cli_command,
                bundle, parts, options, data_key=version_spec.data_key,
                evidence_class=version_spec.evidence_class, category=version_spec.category,
                required=version_spec.required,
            )
            last_ver = bundle.gaia_responses[-1] if bundle.gaia_responses else {}
            gaia_version = (last_ver.get("data") or {}).get(version_spec.data_key) or None
        for spec in GAIA_COMMAND_REGISTRY.values():
            if spec.source_command == "gaia/show-version-product":
                continue
            if not is_gaia_command_supported(spec, gaia_version):
                bundle.gaia_responses.append({
                    "command": spec.source_command,
                    "data": {spec.data_key: ""},
                    "gateway": target,
                    "gateway_uid": gateway.get("uid"),
                    "cluster_member": options.get("gaia_member"),
                    "scope_type": "gateway",
                    "evidence_class": spec.evidence_class,
                    "category": spec.category,
                    "collection_status": CPStatus.UNSUPPORTED_COMMAND.value,
                })
                parts.append(CollectionPart(spec.source_command, CPStatus.UNSUPPORTED_COMMAND.value, True, 0))
                continue
            collector._collect_gaia_command(
                connection, spec.source_command, spec.cli_command,
                bundle, parts, options, data_key=spec.data_key,
                evidence_class=spec.evidence_class, category=spec.category,
                required=spec.required,
            )
    finally:
        connection.disconnect()


def record_gaia_identity_failure(bundle, parts, options, status, message):
    bundle.gaia_responses.append({
        "command": "gaia/identity", "data": {"command_output": ""},
        "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
        "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
        "domain_name": bundle.domain_name,
        "gateway": options.get("gateway"), "cluster_member": options.get("gaia_member"),
        "scope_type": "gateway", "collection_status": status.value, "error": message,
    })
    parts.append(CollectionPart("gaia/identity", status.value, False))


def collect_gaia_command(
    connection, source_command, cli_command, bundle, parts, options, *, data_key,
    evidence_class="operational", category="system", required=False,
):
    try:
        content = connection.send_command(cli_command, read_timeout=60)
        if len(content.encode("utf-8")) > 25_000_000:
            raise CollectionError("Gaia command output exceeds the size limit.")
        safe_content = sanitize_raw_text(content)
        failure_status = _classify_gaia_output(safe_content)
        if failure_status is not None:
            bundle.gaia_responses.append({
                "command": source_command,
                "data": {data_key: ""},
                "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
                "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
                "domain_name": bundle.domain_name,
                "gateway": options.get("_verified_gaia_gateway"),
                "gateway_uid": options.get("_verified_gateway_uid"),
                "cluster_member": options.get("_verified_cluster_member"),
                "scope_type": "gateway",
                "evidence_class": evidence_class,
                "category": category,
                "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
                "expected_response_shape": data_key,
                "collection_status": failure_status.value,
                "source_response": safe_content[:2000],
                "error": "Gaia command returned an error response.",
            })
            parts.append(CollectionPart(source_command, failure_status.value, False))
            return
        if required and not safe_content.strip():
            bundle.gaia_responses.append({
                "command": source_command,
                "data": {data_key: ""},
                "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
                "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
                "domain_name": bundle.domain_name,
                "gateway": options.get("_verified_gaia_gateway"),
                "gateway_uid": options.get("_verified_gateway_uid"),
                "cluster_member": options.get("_verified_cluster_member"),
                "scope_type": "gateway",
                "evidence_class": evidence_class,
                "category": category,
                "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
                "expected_response_shape": data_key,
                "collection_status": CPStatus.API_ERROR.value,
                "error": "Required Gaia command returned empty output.",
            })
            parts.append(CollectionPart(source_command, CPStatus.API_ERROR.value, False))
            return
        status = CPStatus.SUCCESS_WITH_DATA if safe_content.strip() else CPStatus.SUCCESS_EMPTY
        bundle.gaia_responses.append({
            "command": source_command,
            "data": {data_key: safe_content},
            "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
            "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
            "domain_name": bundle.domain_name,
            "gateway": options.get("_verified_gaia_gateway"),
            "gateway_uid": options.get("_verified_gateway_uid"),
            "cluster_member": options.get("_verified_cluster_member"),
            "scope_type": "gateway",
            "evidence_class": evidence_class,
            "category": category,
            "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
            "expected_response_shape": data_key,
            "collection_status": status.value,
            "object_count": 1 if safe_content.strip() else 0,
        })
        parts.append(CollectionPart(
            source_command, status.value, True, 1 if safe_content.strip() else 0,
        ))
        return
    except Exception:
        bundle.gaia_responses.append({
            "command": source_command,
            "data": {data_key: ""},
            "domain": bundle.selected_domain or bundle.domain_name or bundle.domain,
            "domain_uid": bundle.selected_domain_uid or bundle.domain_uid,
            "domain_name": bundle.domain_name,
            "gateway": options.get("_verified_gaia_gateway"),
            "gateway_uid": options.get("_verified_gateway_uid"),
            "cluster_member": options.get("_verified_cluster_member"),
            "scope_type": "gateway",
            "evidence_class": evidence_class,
            "category": category,
            "parser_consumer": "gaia-config" if data_key == "cli_text" else "source-inventory",
            "expected_response_shape": data_key,
            "collection_status": CPStatus.TRANSPORT_ERROR.value,
            "error": "Gaia command collection failed.",
        })
        parts.append(CollectionPart(source_command, CPStatus.TRANSPORT_ERROR.value, False))
        return
