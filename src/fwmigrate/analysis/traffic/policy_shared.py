"""Shared 5-tuple IP, port, and service-token matching utilities for policy lookup."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from re import compile as re_compile, split as re_split

from fwmigrate.analysis.objects.ip_match import parse_ipv4_range

WELL_KNOWN_SERVICES: dict[str, list[tuple[str, int, int]]] = {
    "ALL": [("ALL", 0, 65535)],
    "ANY": [("ALL", 0, 65535)],
    "ALL_TCP": [("TCP", 1, 65535)],
    "TCP": [("TCP", 1, 65535)],
    "ALL_UDP": [("UDP", 1, 65535)],
    "UDP": [("UDP", 1, 65535)],
    "ALL_ICMP": [("ICMP", 0, 65535)],
    "ICMP": [("ICMP", 0, 65535)],
    "PING": [("ICMP", 0, 65535)],
    "HTTP": [("TCP", 80, 80)],
    "HTTPS": [("TCP", 443, 443)],
    "SSH": [("TCP", 22, 22)],
    "TELNET": [("TCP", 23, 23)],
    "DNS": [("TCP", 53, 53), ("UDP", 53, 53)],
    "RDP": [("TCP", 3389, 3389)],
    "SMTP": [("TCP", 25, 25)],
    "SMTPS": [("TCP", 465, 465)],
    "SUBMISSION": [("TCP", 587, 587)],
    "FTP": [("TCP", 21, 21)],
    "NTP": [("UDP", 123, 123)],
    "SNMP": [("UDP", 161, 161), ("UDP", 162, 162)],
    "SYSLOG": [("UDP", 514, 514)],
    "SMB": [("TCP", 445, 445)],
    "LDAP": [("TCP", 389, 389)],
    "LDAPS": [("TCP", 636, 636)],
    "DHCP": [("UDP", 67, 68)],
    "RADIUS": [("UDP", 1812, 1813)],
    "IKE": [("UDP", 500, 500), ("UDP", 4500, 4500)],
}

_PROTO_PORT_RE = re_compile(r"^(TCP|UDP|SCTP)/(\d+)(?:-(\d+))?$")


def strip_port(val: str | None) -> str:
    s = str(val or "").strip()
    if ":" in s and not s.startswith("["):
        return s.split(":", 1)[0].strip()
    return s


def parse_query_ip(query: str) -> IPv4Address | IPv6Address | None:
    try:
        return ip_address(strip_port(query))
    except ValueError:
        return None


def ip_matches_literal(query: str, candidate: str | None) -> bool:
    """Match an IP query (or name query) against an IPv4/IPv6 CIDR, netmask, or range."""
    q_clean = strip_port(query)
    c_clean = str(candidate or "").strip()
    if not c_clean:
        return False
    if q_clean.lower() == c_clean.lower():
        return True

    q_ip = parse_query_ip(q_clean)
    if q_ip is None:
        return False

    if q_ip.version == 4:
        bounds = parse_ipv4_range(c_clean)
        if bounds is not None:
            q_int = int(q_ip)
            return bounds[0] <= q_int <= bounds[1]
        return False

    try:
        net = ip_network(c_clean, strict=False)
        return net.version == 6 and q_ip in net
    except ValueError:
        if "-" in c_clean:
            left, right = c_clean.split("-", 1)
            try:
                lo = IPv6Address(left.strip())
                hi = IPv6Address(right.strip())
                return int(min(lo, hi)) <= int(q_ip) <= int(max(lo, hi))
            except ValueError:
                return False
    return False


def parse_port_specs(spec_str: str | None, proto: str, *, sep_regex: str = r"[\s,]+") -> list[tuple[str, int, int]]:
    """Parse FortiGate space-separated or PAN-OS comma-separated port specs into (proto, lo, hi)."""
    out: list[tuple[str, int, int]] = []
    if not spec_str:
        return out
    for token in re_split(sep_regex, spec_str.strip()):
        dst_part = token.split(":", 1)[0].strip()
        if not dst_part:
            continue
        if "-" in dst_part:
            parts = dst_part.split("-", 1)
            try:
                lo, hi = int(parts[0]), int(parts[1])
                out.append((proto, min(lo, hi), max(lo, hi)))
            except ValueError:
                continue
        else:
            try:
                p = int(dst_part)
                out.append((proto, p, p))
            except ValueError:
                continue
    return out


def expand_service_specs(
    svc_name: str,
    svc_specs: dict[str, list[tuple[str, int, int]]],
    svc_groups: dict[str, list[str]],
    visited: set[str],
) -> list[tuple[str, int, int]]:
    key = svc_name.strip().upper()
    if not key or key in visited:
        return []
    visited.add(key)
    if key in svc_groups:
        out: list[tuple[str, int, int]] = []
        for member in svc_groups[key]:
            out.extend(expand_service_specs(member, svc_specs, svc_groups, visited))
        return out
    return list(svc_specs.get(key, []))


def collect_group_names(grp_name: str, groups: dict[str, list[str]], visited: set[str]) -> set[str]:
    key = grp_name.upper()
    if key in visited:
        return set()
    visited.add(key)
    names: set[str] = {key}
    for member in groups.get(key, []):
        mu = member.upper()
        names.add(mu)
        if mu in groups:
            names.update(collect_group_names(mu, groups, visited))
    return names


def parse_query_specs(
    query: str,
    svc_specs: dict[str, list[tuple[str, int, int]]],
    svc_groups: dict[str, list[str]],
) -> tuple[str, list[tuple[str, int, int]]]:
    q = query.strip().upper()
    if q in ("", "ANY", "ALL", "IP"):
        return q, [("ALL", 0, 65535)]

    m = _PROTO_PORT_RE.match(q)
    if m:
        proto = m.group(1)
        lo = int(m.group(2))
        hi = int(m.group(3)) if m.group(3) else lo
        return q, [(proto, min(lo, hi), max(lo, hi))]

    if q.isdigit():
        p = int(q)
        return q, [("TCP", p, p), ("UDP", p, p)]

    if q in svc_specs:
        return q, svc_specs[q]
    if q in svc_groups:
        return q, expand_service_specs(q, svc_specs, svc_groups, set())
    return q, []


def specs_overlap(pol_specs: list[tuple[str, int, int]], q_specs: list[tuple[str, int, int]]) -> bool:
    for p_proto, p_lo, p_hi in pol_specs:
        if p_proto == "ALL":
            return True
        for q_proto, q_lo, q_hi in q_specs:
            if q_proto == "ALL":
                return True
            if p_proto == q_proto and max(p_lo, q_lo) <= min(p_hi, q_hi):
                return True
    return False


def service_tokens_match(
    pol_tokens: list[str],
    proto_query: str,
    svc_specs: dict[str, list[tuple[str, int, int]]],
    svc_groups: dict[str, list[str]],
    *,
    allow_app_default: bool = False,
) -> bool:
    q_upper, q_specs = parse_query_specs(proto_query, svc_specs, svc_groups)
    if q_upper in ("", "ANY", "ALL", "IP"):
        return True

    for token in pol_tokens:
        tok_upper = token.strip().upper()
        if not tok_upper:
            continue
        if tok_upper in ("ALL", "ANY", q_upper):
            return True
        if allow_app_default and tok_upper == "APPLICATION-DEFAULT":
            return True
        if tok_upper in svc_groups:
            members = collect_group_names(tok_upper, svc_groups, set())
            if q_upper in members or "ALL" in members or "ANY" in members:
                return True
        pol_specs = expand_service_specs(tok_upper, svc_specs, svc_groups, set())
        if pol_specs and q_specs and specs_overlap(pol_specs, q_specs):
            return True
        if not q_specs and q_upper in tok_upper:
            return True
    return False


def contains_unresolved_member(tokens, unresolved, groups, *, normalize=str.upper, visited=frozenset()):
    """Check nested object/service groups for runtime-dependent criteria."""
    for token in tokens or ():
        key = normalize(token)
        if key in unresolved:
            return True
        if key in groups and key not in visited and contains_unresolved_member(
            groups[key], unresolved, groups, normalize=normalize, visited=visited | {key}
        ):
            return True
    return False
