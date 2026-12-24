"""Handler for Junos security policies (zone-pair and global policies) configuration hierarchy."""

from __future__ import annotations

from fwmigrate.extraction.models import ExtractionStatus
from fwmigrate.vendors.juniper_srx.extraction import (
    sanitize_source_attributes,
    sanitize_tokens,
)
from fwmigrate.vendors.juniper_srx.model import (
    JuniperContextConfig, JuniperPolicy, JuniperProvenanceKind, JuniperSourceProvenance,
)
from fwmigrate.vendors.juniper_srx.provenance import record_member_candidate, record_scalar_candidate
from fwmigrate.vendors.juniper_srx.tokenizer import JunosCommand, extract_value_list


def handle_policies_command(cmd: JunosCommand, context: JuniperContextConfig) -> bool:
    """
    Handle security policies commands across:
    1. Zone-pair policies: 'set security policies from-zone <from> to-zone <to> policy <name> ...'
    2. Global policies: 'set security policies global policy <name> ...'
    """
    toks = cmd.tokens
    if len(toks) < 3:
        return False

    first = toks[1].lower()
    second = toks[2].lower()

    if first != "security" or second != "policies":
        return False

    cmd.consumed = True
    cmd.handler = "policies"

    # 1. Global policies: set security policies global policy <name> ...
    if len(toks) >= 6 and toks[3].lower() == "global" and toks[4].lower() == "policy":
        pol_name = toks[5]
        index = _policy_index(context, "global", context.global_policies)
        pol = _get_or_create_policy(context.global_policies, pol_name, "global", None, None, index)
        pol.provenance = JuniperSourceProvenance(
            kind=JuniperProvenanceKind.INHERITED_GROUP if cmd.source_group else JuniperProvenanceKind.LOCAL,
            context=context.context, group_name=cmd.source_group,
        )
        if len(toks) == 6:
            cmd.extraction_status = ExtractionStatus.EXTRACTED
            return True
        return _parse_policy_body(cmd, toks[6:], pol)

    # 2. Zone-pair policies: set security policies from-zone <from> to-zone <to> policy <name> ...
    if (
        len(toks) >= 9
        and toks[3].lower() == "from-zone"
        and toks[5].lower() == "to-zone"
        and toks[7].lower() == "policy"
    ):
        from_z = toks[4]
        to_z = toks[6]
        pol_name = toks[8]
        if context.context_type == "logical-system" and {from_z.lower(), to_z.lower()} & {"global"}:
            cmd.parse_error = "Logical-system zone policies cannot use global as a zone"
            cmd.extraction_status = ExtractionStatus.PARSE_ERROR
            cmd.requires_manual_review = True
            return True
        index = _policy_index(context, "zone", context.policies)
        pol = _get_or_create_policy(context.policies, pol_name, "zone", from_z, to_z, index)
        pol.provenance = JuniperSourceProvenance(
            kind=JuniperProvenanceKind.INHERITED_GROUP if cmd.source_group else JuniperProvenanceKind.LOCAL,
            context=context.context, group_name=cmd.source_group,
        )
        if from_z not in pol.from_zones:
            pol.from_zones.append(from_z)
        if to_z not in pol.to_zones:
            pol.to_zones.append(to_z)

        if len(toks) == 9:
            cmd.extraction_status = ExtractionStatus.EXTRACTED
            return True
        return _parse_policy_body(cmd, toks[9:], pol)

    # Deactivation / unparsed security policies level commands
    cmd.extraction_status = ExtractionStatus.SOURCE_ONLY
    return True


def _policy_index(context, kind, pol_list):
    index = context._policy_indexes.get(kind)
    if index is None:
        index = {
            (policy.name, policy.policy_scope, policy.from_zone, policy.to_zone): policy
            for policy in pol_list
        }
        context._policy_indexes[kind] = index
    return index


def _get_or_create_policy(pol_list, name, scope="zone", from_zone=None, to_zone=None, index=None):
    key = (name, scope, from_zone, to_zone)
    if index is not None:
        policy = index.get(key)
        if policy is not None:
            return policy
    else:
        for policy in pol_list:
            if (policy.name, policy.policy_scope, policy.from_zone, policy.to_zone) == key:
                return policy
    new_p = JuniperPolicy(name=name, policy_scope=scope, from_zone=from_zone, to_zone=to_zone)
    if from_zone:
        new_p.from_zones.append(from_zone)
    if to_zone:
        new_p.to_zones.append(to_zone)
    pol_list.append(new_p)
    if index is not None:
        index[key] = new_p
    return new_p


def _parse_policy_body(
    cmd: JunosCommand, body_toks: list[str], pol: JuniperPolicy
) -> bool:
    if not body_toks:
        cmd.extraction_status = ExtractionStatus.EXTRACTED
        return True

    key = body_toks[0].lower()

    if key == "description" and len(body_toks) >= 2:
        pol.description = " ".join(body_toks[1:])
        record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "description", pol.description, cmd)
        cmd.extraction_status = ExtractionStatus.EXTRACTED
        return True
    elif key == "scheduler-name" and len(body_toks) >= 2:
        pol.scheduler_name = body_toks[1]
        record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "scheduler_name", pol.scheduler_name, cmd)
        cmd.extraction_status = ExtractionStatus.EXTRACTED
        return True
    elif key == "application-services" and len(body_toks) >= 2:
        _record_application_services(pol, body_toks[1:], cmd)
        cmd.extraction_status = ExtractionStatus.PARTIAL
        cmd.requires_manual_review = True
        return True

    # Match criteria: match ...
    if key == "match" and len(body_toks) >= 2:
        match_type = body_toks[1].lower()
        vals = extract_value_list(body_toks[2:]) if len(body_toks) > 2 else []

        if match_type == "source-address":
            for v in vals:
                record_member_candidate(pol.member_candidate_history, "source_addresses", v, cmd)
                if v not in pol.source_addresses:
                    pol.source_addresses.append(v)
            cmd.extraction_status = ExtractionStatus.EXTRACTED
            return True
        elif match_type == "source-address-excluded":
            pol.source_address_excluded = True
            record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "source_address_excluded", True, cmd)
            cmd.extraction_status = ExtractionStatus.PARTIAL
            cmd.requires_manual_review = True
            return True
        elif match_type == "destination-address":
            for v in vals:
                record_member_candidate(pol.member_candidate_history, "destination_addresses", v, cmd)
                if v not in pol.destination_addresses:
                    pol.destination_addresses.append(v)
            cmd.extraction_status = ExtractionStatus.EXTRACTED
            return True
        elif match_type == "destination-address-excluded":
            pol.destination_address_excluded = True
            record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "destination_address_excluded", True, cmd)
            cmd.extraction_status = ExtractionStatus.PARTIAL
            cmd.requires_manual_review = True
            return True
        elif match_type == "application":
            for v in vals:
                record_member_candidate(pol.member_candidate_history, "applications", v, cmd)
                if v not in pol.applications:
                    pol.applications.append(v)
            cmd.extraction_status = ExtractionStatus.EXTRACTED
            return True
        elif match_type == "dynamic-application":
            for v in vals:
                record_member_candidate(pol.member_candidate_history, "dynamic_applications", v, cmd)
                if v not in pol.dynamic_applications:
                    pol.dynamic_applications.append(v)
            cmd.extraction_status = ExtractionStatus.PARTIAL
            cmd.requires_manual_review = True
            return True
        elif match_type == "from-zone":
            for v in vals:
                record_member_candidate(pol.member_candidate_history, "from_zones", v, cmd)
                if v not in pol.from_zones:
                    pol.from_zones.append(v)
            cmd.extraction_status = ExtractionStatus.EXTRACTED
            return True
        elif match_type == "to-zone":
            for v in vals:
                record_member_candidate(pol.member_candidate_history, "to_zones", v, cmd)
                if v not in pol.to_zones:
                    pol.to_zones.append(v)
            cmd.extraction_status = ExtractionStatus.EXTRACTED
            return True
        elif match_type == "source-identity":
            for v in vals:
                record_member_candidate(pol.member_candidate_history, "source_identities", v, cmd)
                if v not in pol.source_identities:
                    pol.source_identities.append(v)
            cmd.extraction_status = ExtractionStatus.PARTIAL
            cmd.requires_manual_review = True
            return True

        # Unknown match condition
        safe_body_toks = sanitize_tokens(body_toks)
        pol.unknown_match_conditions["_".join(safe_body_toks[1:])] = sanitize_source_attributes(
            {"raw": cmd.raw_sanitized}
        )
        cmd.extraction_status = ExtractionStatus.PARTIAL
        cmd.requires_manual_review = True
        return True

    # Action: then ...
    if key == "then" and len(body_toks) >= 2:
        then_act = body_toks[1].lower()
        if then_act in ("permit", "deny", "reject"):
            pol.action = then_act
            record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "action", pol.action, cmd)
            suboption_complete = len(body_toks) == 2
            if then_act == "permit" and len(body_toks) >= 4 and body_toks[2].lower() in {"tunnel", "ipsec-vpn"}:
                pol.vpn_action = body_toks[2].lower()
                record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "vpn_action", pol.vpn_action, cmd)
                ref_index = 4 if body_toks[2].lower() == "tunnel" and body_toks[3].lower() == "ipsec-vpn" else 3
                if len(body_toks) > ref_index:
                    pol.vpn_reference = body_toks[ref_index]
                    record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "vpn_reference", pol.vpn_reference, cmd)
                    suboption_complete = True
            if len(body_toks) > 2:
                safe_body_toks = sanitize_tokens(body_toks)
                pol.permit_option_paths.append(safe_body_toks[2:])
                pol.permit_options["_".join(safe_body_toks[2:])] = sanitize_source_attributes(
                    {"raw": cmd.raw_sanitized}
                )
                if then_act == "permit" and body_toks[2].lower() == "application-services":
                    _record_application_services(pol, body_toks[3:], cmd)
                elif then_act == "permit" and body_toks[2].lower() in {
                    "utm-policy", "idp-policy", "ssl-proxy-profile", "security-intelligence"
                }:
                    ref_key = body_toks[2].lower()
                    refs = pol.security_profile_references.setdefault(ref_key, [])
                    for value in extract_value_list(body_toks[3:]):
                        record_member_candidate(pol.member_candidate_history, f"security_profile:{ref_key}", value, cmd)
                        if value not in refs:
                            refs.append(value)
                    suboption_complete = bool(body_toks[3:])
            cmd.extraction_status = (
                ExtractionStatus.EXTRACTED
                if then_act in ("permit", "deny") and suboption_complete
                else ExtractionStatus.PARTIAL
            )
            if cmd.extraction_status == ExtractionStatus.PARTIAL:
                cmd.requires_manual_review = True
            return True
        elif then_act == "log" and len(body_toks) >= 3:
            log_type = body_toks[2].lower()
            if log_type == "session-init":
                pol.log_session_init = True
                record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "log_session_init", True, cmd)
                cmd.extraction_status = ExtractionStatus.EXTRACTED
                return True
            if log_type == "session-close":
                pol.log_session_close = True
                record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "log_session_close", True, cmd)
                cmd.extraction_status = ExtractionStatus.EXTRACTED
                return True
            option = {"type": log_type, "values": body_toks[3:]}
            record_member_candidate(pol.member_candidate_history, "logging_options", option, cmd)
            pol.logging_options.append(option)
            cmd.extraction_status = ExtractionStatus.SOURCE_ONLY
            return True
        elif then_act == "count":
            pol.count = True
            record_scalar_candidate(pol.field_provenance, pol.field_candidate_history, "count", True, cmd)
            cmd.extraction_status = ExtractionStatus.EXTRACTED
            return True

        safe_body_toks = sanitize_tokens(body_toks)
        pol.unknown_then_options["_".join(safe_body_toks[1:])] = sanitize_source_attributes(
            {"raw": cmd.raw_sanitized}
        )
        cmd.extraction_status = ExtractionStatus.PARTIAL
        cmd.requires_manual_review = True
        return True

    safe_body_toks = sanitize_tokens(body_toks)
    pol.source_attributes["_".join(safe_body_toks)] = sanitize_source_attributes(
        {"raw": cmd.raw_sanitized}
    )
    cmd.extraction_status = ExtractionStatus.SOURCE_ONLY
    return True


def _record_application_services(pol: JuniperPolicy, tokens: list[str], cmd: JunosCommand) -> None:
    values = extract_value_list(tokens)
    if not values:
        return
    profile_keys = {"idp-policy", "utm-policy", "ssl-proxy-profile", "security-intelligence"}
    i = 0
    while i < len(values):
        key = values[i].lower()
        if key in profile_keys:
            i += 1
            refs = []
            while i < len(values) and values[i].lower() not in profile_keys:
                refs.append(values[i])
                i += 1
            target = pol.security_profile_references.setdefault(key, [])
            for value in refs:
                record_member_candidate(pol.member_candidate_history, f"security_profile:{key}", value, cmd)
                if value not in target:
                    target.append(value)
            continue
        record_member_candidate(pol.member_candidate_history, "application_services", values[i], cmd)
        if values[i] not in pol.application_services:
            pol.application_services.append(values[i])
        i += 1
