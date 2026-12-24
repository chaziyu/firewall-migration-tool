"""Bounded configuration-only evidence for chat; never performs network probes."""

from __future__ import annotations

import re
from ipaddress import ip_address
from typing import Any


def entity_pattern(question: str) -> re.Pattern | None:
    terms = list(dict.fromkeys(term.rstrip(".") for term in re.findall(r"[\w.:-]{3,}", question)
                               if any(c.isdigit() or c in "-_." for c in term.rstrip("."))))[:48]
    if not terms:
        return None
    return re.compile(r"(?<![\w.])(?:" + "|".join(re.escape(term) for term in terms) + r")(?![\w.])", re.I)


def matched_vip_rows(rows: list[Any], question: str) -> list[dict[str, Any]]:
    from fwmigrate.web_support.chat_context import requested_policy_ids

    pattern = entity_pattern(question)
    policy_ids = requested_policy_ids(question)
    matches = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("name") or "")
        fields = (row.get("extip"), row.get("mappedip"), row.get("name"), row.get("mapped_addr"))
        if (policy_ids.intersection(str(value) for value in (row.get("vip_policy_ids") or []))
                or name and re.search(r"(?<![\w.])" + re.escape(name) + r"(?![\w.])", question, re.I)
                or pattern and any(pattern.search(str(field)) for field in fields)):
            matches.append(row)
        if len(matches) == 8:
            break
    return matches


def related_policy_keys(vips: list[dict[str, Any]]) -> set[tuple[str, str]]:
    return {(str(vip.get("vdom") or "root"), str(policy_id))
            for vip in vips for policy_id in (vip.get("vip_policy_ids") or [])}


def _concrete_ip(value: Any) -> str | None:
    try:
        return str(ip_address(str(value)))
    except ValueError:
        return None


def _literal_mapped_ips(vip: dict) -> list[str]:
    raw = vip.get("mappedip")
    values = raw if isinstance(raw, (list, tuple)) else [raw]
    return list(dict.fromkeys(ip for value in values if (ip := _concrete_ip(value))))


def vip_relationship_evidence(vips: list[dict[str, Any]], question: str, *, source_verified: bool = True) -> list[dict[str, Any]]:
    """Present typed VIP relationships and conditional local-delivery implications.

    User text is quoted as unverified evidence rather than converted into a
    device inventory. This deliberately does not infer ownership from routes,
    subnet membership, object names, or statements made by the model.
    """
    records = []
    for vip in vips[:8]:
        mapping = {key: vip[key] for key in (
            "name", "vdom", "extip", "extintf", "mappedip", "mapped_addr", "portforward",
            "protocol", "extport", "mappedport", "service", "status", "type", "vip_policy_ids",
        ) if key in vip}
        records.append({"analysis": "VIP mapping and policy references", "provenance": "parsed configuration" if source_verified else "client-supplied preview",
                        **mapping, "limit": "References alone do not establish an effective allow. Omitted fields are unknown."})
        for dest in _literal_mapped_ips(vip)[:4]:
            # Require a literal mapped destination mention and an ownership cue
            # in the same clause; never treat it as verified ownership.
            pattern = re.compile(r"(?<![\w.])" + re.escape(dest) + r"(?!\w|\.\w)")
            clauses = re.split(r"[\n;]|\.\s+(?=[A-Z])", question)
            candidates = []
            for clause in clauses:
                if not pattern.search(clause):
                    continue
                if not re.search(r"\b(?:owns?|owned|belongs to|assigned to|port[- ]channel|interface\s+(?:ip|address)|(?:ip|address)\s+of)\b", clause, re.I):
                    continue
                snippet = clause.strip()[:360]
                if snippet and snippet not in candidates:
                    candidates.append(snippet)
                if len(candidates) == 2:
                    break
            if candidates:
                records.append({
                    "analysis": "Mapped destination ownership check",
                    "provenance": ("parsed VIP destination" if source_verified else "client-supplied VIP destination") + " plus unverified user statements",
                    "name": vip.get("name"), "vdom": vip.get("vdom"), "destination": dest,
                    "user_statements": candidates,
                    "conditional_delivery": "If the address is owned by the stated device, ordinary delivery is local, not transit to a downstream device. A connected subnet or next hop alone does not establish ownership.",
                    "unknowns": "Actual device ownership, forwarding exceptions, live policy match, downstream VPN termination and service dependencies.",
                })
    return records


def _labelled_ip(question: str, label: str) -> str | None:
    # Do not invent a source or choose one of several conflicting values.
    values = {_concrete_ip(value) for value in re.findall(
        r"\b(?:" + label + r")(?:\s+ip)?\s*(?:[:=]|\bis\b)?\s*((?:\d{1,3}\.){3}\d{1,3})\b",
        question, re.I)}
    values.discard(None)
    return next(iter(values)) if len(values) == 1 else None


def _packet_inputs(question: str) -> dict[str, Any] | None:
    src = _labelled_ip(question, "src|source|from")
    dst = _labelled_ip(question, "dst|destination|to")
    ports = {int(p) for p in re.findall(r"\b(?:port|tcp/|udp/)\s*[:=]?\s*(\d{1,5})\b", question, re.I)}
    if not ports and re.search(r"\bssh\b", question, re.I):
        ports = {22}
    if not src or not dst or len(ports) != 1:
        return None
    port = next(iter(ports))
    tcp = bool(re.search(r"\b(?:tcp|ssh)\b", question, re.I))
    udp = bool(re.search(r"\budp\b", question, re.I))
    if not 1 <= port <= 65535 or tcp == udp:
        return None
    return {"src_ip": src, "dst_ip": dst, "dst_port": str(port), "protocol": "tcp" if tcp else "udp"}


def build_analysis_evidence(entry, deps, sections: dict[str, Any], question: str) -> list[dict[str, Any]]:
    """Reuse the existing application simulators only for concrete inputs.

    Current automatic VIP analysis is FortiGate-specific. Other supported vendors
    receive packet-trace evidence only with explicit packet inputs. No live checks.
    """
    from fwmigrate.application.simulator_contracts import SUPPORTED_POLICY_VENDORS
    from fwmigrate.application.simulators import SimulatorsService

    evidence: list[dict[str, Any]] = []
    vendor = entry.source_vendor
    packet = _packet_inputs(question)
    # Scope is explicit only; a trace across ambiguous configuration scopes
    # would not establish an effective firewall decision.
    if packet and vendor in SUPPORTED_POLICY_VENDORS:
        scope = re.search(r"\b(?:vdom|scope|context)\s*[:=]\s*([\w.-]+)", question, re.I)
        if scope:
            packet[{"fortigate": "vdom", "palo_alto": "scope", "cisco_asa": "context"}[vendor]] = scope.group(1)
            result = SimulatorsService(deps).packet_trace(entry, packet)
            evidence.append({"analysis": "Configured packet trace", **packet,
                             **{key: result[key] for key in
                                ("valid", "verdict", "ingress", "egress", "policy", "nat", "return_path", "warnings", "error")
                                if key in result}})
            for step in (result.get("steps") or [])[:8]:
                if isinstance(step, dict):
                    evidence.append({"analysis": "Configured packet trace step",
                                     **{key: step[key] for key in ("step", "stage", "outcome", "detail") if key in step}})
        else:
            evidence.append({"analysis": "Packet trace not run", "reason": "Explicit VDOM / context / scope is required."})
    if vendor != "fortigate":
        return evidence

    vips = matched_vip_rows(sections.get("vips") or [], question)
    if not vips:
        return evidence
    from fwmigrate.vendors.fortigate.security_audit import find_fortigate_inbound_nat_risks

    config = entry.analysis.extracted.config
    selected = {(str(row.get("vdom") or "root"), row.get("name")) for row in vips}
    # Reuse the existing audit; absence of a candidate does not establish safety.
    if entry.cache_key and deps.analysis_cache is not None:
        configured_risks = deps.analysis_cache.get_or_build_derived(
            *entry.cache_key, "chat.fortigate.inbound_nat_risks",
            lambda: find_fortigate_inbound_nat_risks(config),
        )
    else:
        configured_risks = find_fortigate_inbound_nat_risks(config)
    risks = [row for row in configured_risks
             if (str(row.get("vdom") or "root"), row.get("name")) in selected]
    for risk in risks[:8]:
        evidence.append({"analysis": "Configured inbound NAT risk candidate", **risk})
    seen: set[tuple[str, str]] = set()
    service = SimulatorsService(deps)
    for vip in vips:
        vdom = str(vip.get("vdom") or "root")
        for dest in _literal_mapped_ips(vip):
            if (vdom, dest) in seen or len(seen) >= 4:
                continue
            seen.add((vdom, dest))
            route = service.route_lookup(entry, {"dest_ip": dest, "vdom": vdom})
            winner = route.get("winner")
            evidence.append({"analysis": "Configured route to VIP mapped IP", "vdom": vdom,
                             "destination": dest, "candidate_interfaces": route.get("candidate_interfaces"),
                             "route": {key: winner[key] for key in ("type", "destination", "gateway", "interface")
                                       if key in winner} if isinstance(winner, dict) else None,
                             "selection_status": route.get("selection_status"),
                             "dynamic_routing": route.get("dynamic_routing"),
                             "active_policy_routes": route.get("active_policy_routes"),
                             "note": "Configured route candidate only; upstream/downstream and live routing unverified."})
    return evidence
