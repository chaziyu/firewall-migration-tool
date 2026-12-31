"""FortiGate Portable CLI slicer for cross-model testing and selective CLI copy."""

from __future__ import annotations

from dataclasses import dataclass
import re
import shlex
from typing import Any, Iterable, Mapping

from .compact_ast import CompactConfigNode, CompactFortiGateTree
from .parser import parse_fortigate_config
from .security.extraction import _classify_source_key, _normalize_source_key

SECRET_MODES = frozenset({"comment_todo", "omit", "redact_marker"})

_EXTRA_SECRET_KEYS = frozenset({
    "password",
    "passwd",
    "psksecret",
    "secret",
    "secondary-secret",
    "tertiary-secret",
    "auth-password",
    "priv-password",
    "auth-pwd",
    "priv-pwd",
    "api-key",
    "key",
    "private-key",
    "pre-shared-key",
    "group-password",
    "shared-secret",
    "bindpw",
    "client-secret",
    "token",
    "auth-token",
})

_PEM_KEYS = frozenset({"private-key", "certificate", "ca", "crl", "csr"})
_REDACTED_VALUES = frozenset({"[REDACTED]", "<REDACTED>"})
_ENC_PREFIX_RE = re.compile(r"^\s*ENC\s+\S+")
_PEM_START_RE = re.compile(r'^(\s*)(set|append)\s+(\S+)\s+"-----BEGIN\b')
_SET_CMD_RE = re.compile(r"^(\s*)(set|append)\s+(\S+)\s+(.+)$")
_EDIT_RE = re.compile(r'^(\s*)edit\s+(?:"([^"]+)"|(\S+))\s*$')

_INTERFACE_KEYS_ANY_SECTION = frozenset({
    "interface",
    "srcintf",
    "dstintf",
    "extintf",
    "outgoing-interface",
    "incoming-interface",
    "source-interface",
})
_INTERFACE_KEYS_BY_SECTION: dict[str, frozenset[str]] = {
    "system zone": frozenset({"interface"}),
    "zone": frozenset({"interface"}),
    "system sdwan": frozenset({"interface"}),
    "members": frozenset({"interface"}),
    "router static": frozenset({"device"}),
    "router static6": frozenset({"device"}),
    "router policy": frozenset({"input-device", "output-device", "input-device-negate"}),
    "system interface": frozenset({"interface"}),
    "system ha": frozenset({"hbdev", "monitor", "ha-mgmt-interface"}),
}


@dataclass(frozen=True, slots=True)
class PortableCategorySpec:
    id: str
    label: str
    description: str
    risk: str  # "safe" | "warn" | "model_dependent" | "danger"
    default_selected: bool
    sections: tuple[str, ...]


CATEGORY_SPECS: tuple[PortableCategorySpec, ...] = (
    PortableCategorySpec(
        id="objects",
        label="Objects",
        description="Addresses, groups, services, schedules, VIPs, and IP pools.",
        risk="safe",
        default_selected=True,
        sections=(
            "firewall address",
            "firewall address6",
            "firewall addrgrp",
            "firewall addrgrp6",
            "firewall wildcard-fqdn custom",
            "firewall wildcard-fqdn group",
            "firewall internet-service-custom",
            "firewall internet-service-group",
            "firewall service category",
            "firewall service custom",
            "firewall service group",
            "firewall schedule onetime",
            "firewall schedule recurring",
            "firewall schedule group",
            "firewall vip",
            "firewall vip6",
            "firewall vipgrp",
            "firewall vipgrp6",
            "firewall ippool",
            "firewall ippool6",
            "firewall multicast-address",
            "firewall multicast-address6",
            "firewall ldb-monitor",
            "firewall proxy-address",
            "firewall proxy-addrgrp",
        ),
    ),
    PortableCategorySpec(
        id="security_profiles",
        label="Security Profiles",
        description="AV, web/DNS filter, app control, IPS, SSL inspection, and profile groups.",
        risk="safe",
        default_selected=True,
        sections=(
            "antivirus settings",
            "antivirus profile",
            "webfilter urlfilter",
            "webfilter content",
            "webfilter profile",
            "dnsfilter domain-filter",
            "dnsfilter profile",
            "application list",
            "ips custom",
            "ips sensor",
            "firewall profile-protocol-options",
            "firewall ssl-ssh-profile",
            "dlp sensor",
            "file-filter profile",
            "emailfilter profile",
            "voip profile",
            "waf profile",
            "icap profile",
            "firewall profile-group",
        ),
    ),
    PortableCategorySpec(
        id="routing_sdwan",
        label="Routing & SD-WAN",
        description="Static routes, dynamic routing protocols, policy routes, and SD-WAN.",
        risk="warn",
        default_selected=True,
        sections=(
            "router access-list",
            "router access-list6",
            "router prefix-list",
            "router prefix-list6",
            "router route-map",
            "router key-chain",
            "router static",
            "router static6",
            "router policy",
            "router policy6",
            "router rip",
            "router ripng",
            "router ospf",
            "router ospf6",
            "router bgp",
            "router isis",
            "router multicast",
            "system virtual-wan-link",
            "system sdwan",
        ),
    ),
    PortableCategorySpec(
        id="vpn",
        label="VPN (IPsec & SSL)",
        description="IPsec phase1/phase2 tunnels and SSL VPN portals (PSK secrets guarded).",
        risk="warn",
        default_selected=False,
        sections=(
            "vpn ipsec phase1-interface",
            "vpn ipsec phase2-interface",
            "vpn ipsec phase1",
            "vpn ipsec phase2",
            "vpn ipsec manualkey",
            "vpn ipsec manualkey-interface",
            "vpn ipsec concentrator",
            "vpn ipsec forticlient",
            "vpn ssl settings",
            "vpn ssl web host-check-software",
            "vpn ssl web portal",
            "vpn ssl web user-group-bookmark",
        ),
    ),
    PortableCategorySpec(
        id="policies",
        label="Policies & NAT",
        description="Firewall policies, central SNAT, shaping, local-in, and DoS policies.",
        risk="warn",
        default_selected=True,
        sections=(
            "firewall shaper traffic-shaper",
            "firewall shaper per-ip-shaper",
            "firewall policy",
            "firewall policy6",
            "firewall policy46",
            "firewall policy64",
            "firewall central-snat-map",
            "firewall shaping-policy",
            "firewall local-in-policy",
            "firewall local-in-policy6",
            "firewall security-policy",
            "firewall DoS-policy",
            "firewall DoS-policy6",
            "firewall multicast-policy",
            "firewall multicast-policy6",
            "firewall interface-policy",
            "firewall interface-policy6",
            "firewall proxy-policy",
            "firewall decrypted-traffic-mirror",
            "firewall sniffer",
            "firewall traffic-class",
        ),
    ),
    PortableCategorySpec(
        id="users_auth",
        label="Users & Auth",
        description="Local users, groups, LDAP, RADIUS, TACACS+, and FSSO (passwords guarded).",
        risk="warn",
        default_selected=False,
        sections=(
            "user setting",
            "user fortitoken",
            "user ldap",
            "user radius",
            "user tacacs+",
            "user pop3",
            "user fsso",
            "user fsso-polling",
            "user peer",
            "user peergrp",
            "user local",
            "user group",
        ),
    ),
    PortableCategorySpec(
        id="interfaces_zones",
        label="Interfaces & Zones",
        description="Interfaces, VLANs, zones, tunnels, and DHCP servers (port names vary by model).",
        risk="model_dependent",
        default_selected=False,
        sections=(
            "system interface",
            "system vlan",
            "system switch-interface",
            "system virtual-switch",
            "system gre-tunnel",
            "system ipip-tunnel",
            "system sit-tunnel",
            "system vxlan",
            "system zone",
            "system dhcp server",
            "system dhcp6 server",
        ),
    ),
    PortableCategorySpec(
        id="system_ha",
        label="System, HA & Admin",
        description="Global settings, HA cluster, admin accounts, SNMP, and certificates.",
        risk="danger",
        default_selected=False,
        sections=(
            "system global",
            "system settings",
            "system dns",
            "system ntp",
            "system accprofile",
            "system admin",
            "system ha",
            "system cluster-sync",
            "system snmp sysinfo",
            "system snmp community",
            "system snmp user",
            "system central-management",
            "system fortiguard",
            "vpn certificate ca",
            "vpn certificate local",
            "vpn certificate remote",
            "vpn certificate crl",
        ),
    ),
    PortableCategorySpec(
        id="other",
        label="Other Sections",
        description="Remaining FortiOS sections not in the standard categories.",
        risk="model_dependent",
        default_selected=False,
        sections=(),
    ),
)

_CATEGORY_BY_ID: dict[str, PortableCategorySpec] = {spec.id: spec for spec in CATEGORY_SPECS}
_SECTION_TO_CATEGORY: dict[str, str] = {
    section: spec.id
    for spec in CATEGORY_SPECS
    for section in spec.sections
}
_SECTION_ORDER_INDEX: dict[str, int] = {
    section: idx
    for idx, section in enumerate(section for spec in CATEGORY_SPECS for section in spec.sections)
}
DEFAULT_CATEGORIES: tuple[str, ...] = tuple(
    spec.id for spec in CATEGORY_SPECS if spec.default_selected
)


@dataclass(frozen=True, slots=True)
class _SectionSlice:
    category_id: str
    section_name: str
    scope_kind: str  # "root" | "global" | "vdom"
    vdom: str | None
    node: CompactConfigNode
    start_line: int
    end_line: int


def _is_secret_key(key_name: str, raw_val: str) -> bool:
    stripped = raw_val.strip()
    unquoted = stripped.strip('"')
    if unquoted in _REDACTED_VALUES or _ENC_PREFIX_RE.match(unquoted):
        return True
    classification = _classify_source_key(_normalize_source_key(key_name))
    if classification == 1:
        return False
    return key_name.lower() in _EXTRA_SECRET_KEYS or classification == 2


def _split_cli_tokens(raw_val: str) -> list[str] | None:
    try:
        return shlex.split(raw_val, posix=True)
    except ValueError:
        return None


def _format_cli_tokens(tokens: list[str]) -> str:
    formatted: list[str] = []
    for tok in tokens:
        escaped = tok.replace("\\", "\\\\").replace('"', '\\"')
        formatted.append(f'"{escaped}"')
    return " ".join(formatted)


def _is_interface_key(section_name: str, key_name: str) -> bool:
    key_low = key_name.lower()
    if key_low in _INTERFACE_KEYS_ANY_SECTION:
        return True
    allowed = _INTERFACE_KEYS_BY_SECTION.get(section_name.lower())
    return bool(allowed and key_low in allowed)


def _collect_section_slices(tree: CompactFortiGateTree) -> tuple[list[_SectionSlice], list[str], bool]:
    slices: list[_SectionSlice] = []
    vdoms: list[str] = []
    has_vdom_wrapper = False

    def add_node(node: CompactConfigNode, *, scope_kind: str, vdom: str | None) -> None:
        if node.start_line_number is None or node.end_line_number is None:
            return
        cat_id = _SECTION_TO_CATEGORY.get(node.name, "other")
        slices.append(
            _SectionSlice(
                category_id=cat_id,
                section_name=node.name,
                scope_kind=scope_kind,
                vdom=vdom,
                node=node,
                start_line=node.start_line_number,
                end_line=node.end_line_number,
            )
        )

    for top in tree.configs:
        if top.name == "global":
            has_vdom_wrapper = True
            for child in top.children:
                add_node(child, scope_kind="global", vdom=None)
        elif top.name == "vdom":
            has_vdom_wrapper = True
            for edit in top.edits:
                if edit.name not in vdoms:
                    vdoms.append(edit.name)
                for child in edit.children:
                    add_node(child, scope_kind="vdom", vdom=edit.name)
        else:
            add_node(top, scope_kind="root", vdom=None)

    return slices, vdoms, has_vdom_wrapper


def _discover_interfaces(slices: list[_SectionSlice]) -> list[str]:
    found: dict[str, None] = {}

    def walk_config(node: CompactConfigNode) -> None:
        sec_low = node.name.lower()
        if sec_low == "system interface":
            for edit in node.edits:
                if edit.name:
                    found.setdefault(edit.name, None)
        for cmd in node.commands:
            key = getattr(cmd, "key", None)
            values = getattr(cmd, "values", ())
            if key and values and _is_interface_key(sec_low, key):
                for val in values:
                    if val and val not in {"any", "all"}:
                        found.setdefault(val, None)
        for edit in node.edits:
            for cmd in edit.commands:
                key = getattr(cmd, "key", None)
                values = getattr(cmd, "values", ())
                if key and values and _is_interface_key(sec_low, key):
                    for val in values:
                        if val and val not in {"any", "all"}:
                            found.setdefault(val, None)
            for child in edit.children:
                walk_config(child)
        for child in node.children:
            walk_config(child)

    for sl in slices:
        walk_config(sl.node)
    return list(found)


def _dedent_slice_lines(raw_lines: list[str]) -> list[str]:
    if not raw_lines:
        return []
    first = raw_lines[0]
    base_indent = len(first) - len(first.lstrip(" \t"))
    if base_indent == 0:
        return list(raw_lines)
    prefix = first[:base_indent]
    dedented: list[str] = []
    for line in raw_lines:
        if line.startswith(prefix):
            dedented.append(line[base_indent:])
        else:
            dedented.append(line.lstrip(" \t") if not line.strip() else line)
    return dedented


def _render_secret_line(
    secret_mode: str,
    indent: str,
    op: str,
    key_name: str,
    *,
    is_pem: bool,
) -> str | None:
    if secret_mode == "omit":
        return None
    if secret_mode == "redact_marker":
        placeholder = "-----REDACTED PEM-----" if is_pem else "<REDACTED>"
        return f'{indent}{op} {key_name} "{placeholder}"'
    placeholder = "<paste-pem-block>" if is_pem else "<enter-secret>"
    return f'{indent}# [SET MANUALLY] {op} {key_name} "{placeholder}"'


def _process_slice_lines(
    sl: _SectionSlice,
    source_lines: list[str],
    *,
    secret_mode: str,
    interface_map: Mapping[str, str],
) -> tuple[list[str], list[dict[str, str]]]:
    raw_lines = source_lines[sl.start_line - 1 : sl.end_line]
    lines = _dedent_slice_lines(raw_lines)

    out: list[str] = []
    skipped_secrets: list[dict[str, str]] = []
    section_stack: list[str] = []
    current_edit: str | None = None
    in_pem_key: str | None = None
    in_pem_op = "set"
    in_pem_indent = ""
    in_multiline_quote = False

    for line in lines:
        stripped = line.strip()
        if in_multiline_quote:
            out.append(line)
            if line.count('"') % 2 == 1:
                in_multiline_quote = False
            continue
        if in_pem_key is not None:
            if "-----END " in line or (stripped.endswith('"') and not stripped.startswith("-----")):
                rendered = _render_secret_line(secret_mode, in_pem_indent, in_pem_op, in_pem_key, is_pem=True)
                if rendered is not None:
                    out.append(rendered)
                skipped_secrets.append({
                    "vdom": sl.vdom or ("global" if sl.scope_kind == "global" else ""),
                    "section": section_stack[-1] if section_stack else sl.section_name,
                    "object_name": current_edit or "",
                    "key": in_pem_key,
                })
                in_pem_key = None
            continue

        if stripped.startswith("config "):
            section_stack.append(stripped[7:].strip())
            current_edit = None
            out.append(line)
            continue
        if stripped == "end" and section_stack:
            section_stack.pop()
            current_edit = None
            out.append(line)
            continue
        if stripped == "next":
            current_edit = None
            out.append(line)
            continue

        active_section = section_stack[-1] if section_stack else sl.section_name
        edit_m = _EDIT_RE.match(line)
        if edit_m:
            current_edit = edit_m.group(2) or edit_m.group(3)
            if active_section == "system interface" and current_edit in interface_map:
                e_indent = edit_m.group(1)
                mapped_name = interface_map[current_edit]
                out.append(f'{e_indent}edit "{mapped_name}"')
                current_edit = mapped_name
                continue
            out.append(line)
            continue

        pem_m = _PEM_START_RE.match(line)
        if pem_m and pem_m.group(3).lower() in _PEM_KEYS:
            p_indent, p_op, p_key = pem_m.group(1), pem_m.group(2), pem_m.group(3)
            if "-----END " in line and stripped.endswith('"'):
                rendered = _render_secret_line(secret_mode, p_indent, p_op, p_key, is_pem=True)
                if rendered is not None:
                    out.append(rendered)
                skipped_secrets.append({
                    "vdom": sl.vdom or ("global" if sl.scope_kind == "global" else ""),
                    "section": active_section,
                    "object_name": current_edit or "",
                    "key": p_key,
                })
            else:
                in_pem_key = p_key
                in_pem_op = p_op
                in_pem_indent = p_indent
            continue

        set_m = _SET_CMD_RE.match(line)
        if set_m:
            s_indent, op, key_name, raw_val = set_m.group(1), set_m.group(2), set_m.group(3), set_m.group(4)
            key_low = key_name.lower()

            if _is_secret_key(key_name, raw_val):
                rendered = _render_secret_line(secret_mode, s_indent, op, key_name, is_pem=False)
                if rendered is not None:
                    out.append(rendered)
                skipped_secrets.append({
                    "vdom": sl.vdom or ("global" if sl.scope_kind == "global" else ""),
                    "section": active_section,
                    "object_name": current_edit or "",
                    "key": key_name,
                })
                continue

            if active_section == "system snmp community" and key_low == "name":
                rendered = _render_secret_line(secret_mode, s_indent, op, key_name, is_pem=False)
                if rendered is not None:
                    out.append(rendered)
                skipped_secrets.append({
                    "vdom": sl.vdom or ("global" if sl.scope_kind == "global" else ""),
                    "section": active_section,
                    "object_name": current_edit or "",
                    "key": key_name,
                })
                continue

            if interface_map and _is_interface_key(active_section, key_name):
                tokens = _split_cli_tokens(raw_val)
                if tokens is not None:
                    mapped = [interface_map.get(tok, tok) for tok in tokens]
                    if mapped != tokens:
                        out.append(f"{s_indent}{op} {key_name} {_format_cli_tokens(mapped)}")
                        continue

        out.append(line)
        if not stripped.startswith("#") and line.count('"') % 2 == 1:
            in_multiline_quote = True

    return out, skipped_secrets


def _format_scope_wrapped(
    rendered_slices: list[tuple[_SectionSlice, list[str]]],
    *,
    strip_vdom_wrapper: bool,
) -> str:
    if not rendered_slices:
        return ""
    if strip_vdom_wrapper:
        parts = ["\n".join(lines) for _, lines in rendered_slices if lines]
        return "\n".join(parts)

    # Group contiguous items by (scope_kind, vdom) while preserving dependency order.
    chunks: list[str] = []
    idx = 0
    while idx < len(rendered_slices):
        sl, lines = rendered_slices[idx]
        if sl.scope_kind == "root":
            if lines:
                chunks.append("\n".join(lines))
            idx += 1
            continue

        scope_kind = sl.scope_kind
        vdom = sl.vdom
        group_lines: list[list[str]] = []
        while idx < len(rendered_slices) and rendered_slices[idx][0].scope_kind == scope_kind and rendered_slices[idx][0].vdom == vdom:
            if rendered_slices[idx][1]:
                group_lines.append(rendered_slices[idx][1])
            idx += 1

        if not group_lines:
            continue

        if scope_kind == "global":
            inner = "\n".join("    " + ln if ln else "" for block in group_lines for ln in block)
            chunks.append(f"config global\n{inner}\nend")
        else:
            inner = "\n".join("        " + ln if ln else "" for block in group_lines for ln in block)
            chunks.append(f'config vdom\n    edit "{vdom}"\n{inner}\n    next\nend')

    return "\n".join(chunks)


def build_fortigate_portable_cli(
    source_text: str,
    *,
    categories: Iterable[str] | None = None,
    secret_mode: str = "comment_todo",
    vdoms: Iterable[str] | None = None,
    strip_vdom_wrapper: bool = False,
    interface_map: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build dependency-ordered, secret-safe FortiGate CLI snippets for cross-model reuse."""
    with parse_fortigate_config(source_text) as tree:
        return _build_fortigate_portable_cli(
            tree, source_text, categories=categories, secret_mode=secret_mode, vdoms=vdoms,
            strip_vdom_wrapper=strip_vdom_wrapper, interface_map=interface_map,
        )


def _build_fortigate_portable_cli(
    tree: CompactFortiGateTree,
    source_text: str,
    *,
    categories: Iterable[str] | None,
    secret_mode: str,
    vdoms: Iterable[str] | None,
    strip_vdom_wrapper: bool,
    interface_map: Mapping[str, str] | None,
) -> dict[str, Any]:
    """Build dependency-ordered, secret-safe FortiGate CLI snippets for cross-model reuse."""
    if secret_mode not in SECRET_MODES:
        raise ValueError(f"secret_mode must be one of: {', '.join(sorted(SECRET_MODES))}")

    clean_iface_map = {
        str(k).strip(): str(v).strip()
        for k, v in (interface_map or {}).items()
        if str(k).strip() and str(v).strip() and str(k).strip() != str(v).strip()
    }

    slices, detected_vdoms, has_vdom_wrapper = _collect_section_slices(tree)
    discovered_interfaces = _discover_interfaces(slices)
    source_lines = source_text.splitlines()

    if categories is None:
        selected_cat_ids = set(DEFAULT_CATEGORIES)
    else:
        requested = [str(item).strip() for item in categories if str(item).strip()]
        invalid = [item for item in requested if item not in _CATEGORY_BY_ID]
        if invalid:
            raise ValueError(f"Unknown FortiGate CLI categories: {', '.join(invalid)}")
        selected_cat_ids = set(requested)

    selected_vdom_set: set[str] | None = None
    if vdoms is not None:
        cleaned_vdoms = {str(v).strip() for v in vdoms if str(v).strip()}
        if cleaned_vdoms:
            selected_vdom_set = cleaned_vdoms

    # Count per category across matching VDOM scope.
    counts_by_cat: dict[str, int] = {spec.id: 0 for spec in CATEGORY_SPECS}
    edits_by_cat: dict[str, int] = {spec.id: 0 for spec in CATEGORY_SPECS}
    scoped_slices: list[_SectionSlice] = []
    for sl in slices:
        if selected_vdom_set is not None:
            if sl.scope_kind == "vdom" and sl.vdom not in selected_vdom_set:
                continue
            if sl.scope_kind == "global" and "global" not in selected_vdom_set:
                continue
        scoped_slices.append(sl)
        counts_by_cat[sl.category_id] += 1
        edits_by_cat[sl.category_id] += len(sl.node.edits)

    available_categories = [
        {
            "id": spec.id,
            "label": spec.label,
            "description": spec.description,
            "risk": spec.risk,
            "default_selected": spec.default_selected,
            "section_count": counts_by_cat[spec.id],
            "entry_count": edits_by_cat[spec.id],
        }
        for spec in CATEGORY_SPECS
    ]

    blocks: list[dict[str, Any]] = []
    all_rendered: list[tuple[_SectionSlice, list[str]]] = []
    all_skipped_secrets: list[dict[str, str]] = []

    for spec in CATEGORY_SPECS:
        if spec.id not in selected_cat_ids:
            continue
        cat_slices = [sl for sl in scoped_slices if sl.category_id == spec.id]
        if not cat_slices:
            continue

        # Sort within category by canonical FortiOS dependency order, preserving original order on ties.
        cat_slices.sort(key=lambda item: _SECTION_ORDER_INDEX.get(item.section_name, 10_000))

        cat_rendered: list[tuple[_SectionSlice, list[str]]] = []
        cat_secret_count = 0
        for sl in cat_slices:
            lines, secrets = _process_slice_lines(
                sl,
                source_lines,
                secret_mode=secret_mode,
                interface_map=clean_iface_map,
            )
            cat_rendered.append((sl, lines))
            all_rendered.append((sl, lines))
            all_skipped_secrets.extend(secrets)
            cat_secret_count += len(secrets)

        cli_text = _format_scope_wrapped(cat_rendered, strip_vdom_wrapper=strip_vdom_wrapper)
        blocks.append({
            "id": spec.id,
            "label": spec.label,
            "risk": spec.risk,
            "sections": list(dict.fromkeys(sl.section_name for sl in cat_slices)),
            "entry_count": sum(len(sl.node.edits) for sl in cat_slices),
            "line_count": len(cli_text.splitlines()) if cli_text else 0,
            "secret_count": cat_secret_count,
            "cli_text": cli_text,
        })

    combined_cli = _format_scope_wrapped(all_rendered, strip_vdom_wrapper=strip_vdom_wrapper)

    warnings: list[str] = []
    if "policies" in selected_cat_ids and "objects" not in selected_cat_ids and counts_by_cat["objects"] > 0:
        warnings.append("Policies are selected without Objects; ensure referenced addresses and services already exist on the target device.")
    if "policies" in selected_cat_ids and "interfaces_zones" not in selected_cat_ids and discovered_interfaces:
        unmapped = [iface for iface in discovered_interfaces if iface not in clean_iface_map]
        if unmapped:
            warnings.append(
                "Interfaces & Zones are excluded for cross-model safety. Ensure target ports exist or map: "
                + ", ".join(unmapped[:8])
                + ("..." if len(unmapped) > 8 else "")
            )
    if "system_ha" in selected_cat_ids and counts_by_cat["system_ha"] > 0:
        warnings.append("System, HA & Admin is selected; review global/HA/admin blocks carefully before pasting onto another appliance.")
    if secret_mode == "redact_marker" and all_skipped_secrets:
        warnings.append("Secret Mode uses '<REDACTED>' placeholders; do not paste verbatim onto a live FortiGate without replacing secrets.")

    return {
        "vendor": "fortigate",
        "secret_mode": secret_mode,
        "has_vdom_wrapper": has_vdom_wrapper,
        "vdoms": detected_vdoms,
        "discovered_interfaces": discovered_interfaces,
        "available_categories": available_categories,
        "blocks": blocks,
        "combined_cli": combined_cli,
        "combined_line_count": len(combined_cli.splitlines()) if combined_cli else 0,
        "skipped_secrets": all_skipped_secrets,
        "warnings": warnings,
    }


__all__ = [
    "CATEGORY_SPECS",
    "DEFAULT_CATEGORIES",
    "PortableCategorySpec",
    "SECRET_MODES",
    "build_fortigate_portable_cli",
]
