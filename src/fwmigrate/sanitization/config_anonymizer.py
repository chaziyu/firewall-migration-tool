"""Syntax-aware deterministic configuration sanitizer for FortiGate and Palo Alto."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
import difflib
import ipaddress
import re
import xml.etree.ElementTree as ET

from fwmigrate.native_runtime import load_extension
from fwmigrate.sanitization.secret_redaction import is_sensitive_key
from fwmigrate.vendors.cisco_asa.sanitizer import sanitize_cisco_asa_source
from fwmigrate.vendors.cisco_asa.section_scanner import scan_cisco_asa_sections
from fwmigrate.vendors.fortigate.parser import FortiGateParser
from fwmigrate.vendors.fortigate.security.extraction import (
    _classify_source_key,
    _normalize_source_key,
)
from fwmigrate.vendors.fortigate.tokenizer import FortiGateTokenizer
from fwmigrate.vendors.palo_alto.sanitization import _is_metadata_node
from fwmigrate.vendors.palo_alto.xml_loader import reject_unsafe_xml_declarations

_sanitize_native = load_extension("fwmigrate.sanitization._sanitize_native")

_SECRET_KEYS_FG = frozenset({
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

_PEM_KEYS_FG = frozenset({"private-key", "certificate", "ca", "crl", "csr"})
_AUTOMATION_PAYLOAD_KEYS_FG = frozenset({"script", "http-url", "http-headers", "http-body", "email-body", "email-from", "email-to", "email-subject", "uri", "message", "aws-api-key", "alicloud-access-key-secret"})

_SECRET_TAGS_PA = frozenset({
    "phash",
    "password",
    "pre-shared-key",
    "psk",
    "secret",
    "bind-password",
    "private-key",
    "public-key",
    "community",
    "authpwd",
    "privpwd",
    "api-key",
    "master-key",
    "key",
    "shared-secret",
    "token",
})

_PEM_TAGS_PA = frozenset({"private-key", "certificate", "public-key", "ca", "crl", "csr"})

_BUILTIN_USERNAMES = frozenset({"admin", "root", "guest", "system", "all", "any"})

_ALLOWLIST_DOMAINS = frozenset({
    "fortiguard.net",
    "fortinet.com",
    "fortinet.net",
    "paloaltonetworks.com",
    "ntp.org",
    "pool.ntp.org",
    "example.com",
    "example.invalid",
    "localdomain",
    "localhost.localdomain",
})

_BUILTIN_PA_NAMES = frozenset({
    "vsys1",
    "shared",
    "global",
    "localhost.localdomain",
    "any",
    "all",
    "none",
    "application-default",
    "trust",
    "untrust",
    "default",
})

_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\d.])")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")
_FQDN_RE = re.compile(
    r"\b(?:[A-Za-z0-9-]{1,63}\.)+(?:[A-Za-z]{2,24}|local|internal|lan|corp)\b"
)

_DOC_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)
_DOC_PREFIX_BASES = ("198.51.100", "203.0.113", "192.0.2")
_CGNAT_NET = ipaddress.IPv4Network("100.64.0.0/10")
_MULTICAST_START = int(ipaddress.IPv4Address("224.0.0.0"))
_REDACTED_VALUES = frozenset({"[REDACTED]", "<REDACTED>"})


@dataclass
class SanitizeOptions:
    """User-selected sanitization mode and options."""

    mode: str = "secrets_only"  # secrets_only | identifiers_only | full_anonymize
    shift_private_ips: bool = False
    mask_comments: bool = True
    custom_keywords: tuple[str, ...] = ()


@dataclass
class SanitizeResult:
    """Sanitized configuration text, counts, mapping table, and validation status."""

    vendor: str
    mode: str
    sanitized_text: str
    counts: dict[str, int] = field(default_factory=dict)
    mapping: dict[str, dict[str, str]] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    parser_valid: bool = True


def normalize_sanitizer_vendor(vendor: str | None) -> str | None:
    """Normalize vendor names to canonical 'fortigate', 'palo_alto', or 'cisco_asa'."""
    if not vendor:
        return None
    low = vendor.strip().lower().replace("-", "_").replace(" ", "_")
    if low in {"fortigate", "fortios"}:
        return "fortigate"
    if low in {"palo_alto", "paloalto", "panos", "pan_os"}:
        return "palo_alto"
    if low in {"cisco_asa", "asa", "ciscoasa"}:
        return "cisco_asa"
    raise ValueError(f"Configuration Sanitizer supports fortigate, palo_alto, and cisco_asa only, got {vendor!r}.")


def detect_config_vendor(text: str, filename: str = "") -> str:
    """Detect whether text/filename is Palo Alto XML, Cisco ASA CLI, or FortiGate CLI."""
    if filename.lower().endswith(".xml"):
        return "palo_alto"
    head = text.lstrip()
    if head.startswith(("<?xml", "<config", "<response")):
        return "palo_alto"
    sample = text[:8192]
    if re.search(r"(?im)^\s*(?:ASA|PIX)\s+Version\b", sample) or (
        re.search(r"(?im)^\s*nameif\s+\S+", sample) and re.search(r"(?im)^\s*security-level\s+\d+", sample)
    ):
        return "cisco_asa"
    return "fortigate"


def _is_ipv4_netmask(ip_obj: ipaddress.IPv4Address) -> bool:
    """Return True for 0.0.0.0 and valid contiguous-1-bit IPv4 subnet masks."""
    val = int(ip_obj)
    if val == 0:
        return True
    inv = (~val) & 0xFFFFFFFF
    return (inv & (inv + 1)) == 0


def _is_allowlisted_domain(domain: str) -> bool:
    dlow = domain.strip().lower().rstrip(".")
    return any(
        dlow == allowed or dlow.endswith(f".{allowed}")
        for allowed in _ALLOWLIST_DOMAINS
    )


class _DeterministicMapper:
    """Prefix-preserving and deterministic identifier mapper."""

    def __init__(self, options: SanitizeOptions) -> None:
        self.options = options
        self.counts: dict[str, int] = {
            "secrets": 0,
            "certificates": 0,
            "public_ips": 0,
            "private_ips": 0,
            "hostnames": 0,
            "serials": 0,
            "usernames": 0,
            "domains": 0,
            "comments": 0,
            "keywords": 0,
        }
        self.mapping: dict[str, dict[str, str]] = {
            "public_ips": {},
            "private_ips": {},
            "hostnames": {},
            "serials": {},
            "usernames": {},
            "domains": {},
            "keywords": {},
        }
        self._pub_prefix_map: dict[tuple[int, int, int], str] = {}
        self._priv_prefix_map: dict[tuple[int, int, int], str] = {}
        self._sorted_keywords = tuple(
            sorted(
                {kw.strip() for kw in options.custom_keywords if kw and kw.strip()},
                key=len,
                reverse=True,
            )
        )
        for idx, kw in enumerate(self._sorted_keywords, start=1):
            self.mapping["keywords"][kw] = f"ORG-{idx:02d}"

    def map_hostname(self, original: str) -> str:
        orig = original.strip()
        if not orig:
            return orig
        if orig not in self.mapping["hostnames"]:
            idx = len(self.mapping["hostnames"]) + 1
            self.mapping["hostnames"][orig] = f"FW-SANITIZED-{idx:02d}"
        self.counts["hostnames"] += 1
        return self.mapping["hostnames"][orig]

    def map_serial(self, original: str) -> str:
        orig = original.strip()
        if not orig:
            return orig
        if orig not in self.mapping["serials"]:
            m = re.match(r"^(FG[A-Z0-9]{4}|FGT[A-Z0-9]{3})([A-Z0-9]{6,})$", orig, re.IGNORECASE)
            if m:
                prefix = m.group(1).upper()
                suffix_len = len(m.group(2))
                idx = len(self.mapping["serials"]) + 1
                fake = prefix + f"{idx:0{suffix_len}d}"[-suffix_len:]
            else:
                idx = len(self.mapping["serials"]) + 1
                fake = f"0000000000{idx:02d}"[-12:]
            self.mapping["serials"][orig] = fake
        self.counts["serials"] += 1
        return self.mapping["serials"][orig]

    def map_username(self, original: str) -> str:
        orig = original.strip()
        if not orig or orig.lower() in _BUILTIN_USERNAMES:
            return orig
        if orig not in self.mapping["usernames"]:
            idx = len(self.mapping["usernames"]) + 1
            self.mapping["usernames"][orig] = f"user-{idx:02d}"
        self.counts["usernames"] += 1
        return self.mapping["usernames"][orig]

    def apply_keywords(self, text: str) -> str:
        if not self._sorted_keywords or not text:
            return text
        out = text
        for kw in self._sorted_keywords:
            repl = self.mapping["keywords"][kw]
            pattern = re.compile(re.escape(kw), re.IGNORECASE)
            if self.options.mode == "identifiers_only":
                # Do not let a numeric customer/site keyword rewrite IPv4
                # literals or their CIDR lengths in the IP-preserving preset.
                parts = []
                cursor = 0
                n = 0
                for match in _IPV4_RE.finditer(out):
                    segment, hits = pattern.subn(repl, out[cursor:match.start()])
                    parts.extend((segment, match.group(0)))
                    n += hits
                    cursor = match.end()
                segment, hits = pattern.subn(repl, out[cursor:])
                parts.append(segment)
                n += hits
                out = "".join(parts)
            else:
                out, n = pattern.subn(repl, out)
            self.counts["keywords"] += n
        return out

    def _next_public_prefix(self, prefix_key: tuple[int, int, int]) -> str:
        if prefix_key not in self._pub_prefix_map:
            idx = len(self._pub_prefix_map)
            if idx < len(_DOC_PREFIX_BASES):
                self._pub_prefix_map[prefix_key] = _DOC_PREFIX_BASES[idx]
            else:
                off = idx - len(_DOC_PREFIX_BASES)
                third = (off % 250) + 1
                second = 18 + (off // 250) % 2
                self._pub_prefix_map[prefix_key] = f"198.{second}.{third}"
        return self._pub_prefix_map[prefix_key]

    def _next_private_prefix(self, prefix_key: tuple[int, int, int]) -> str:
        if prefix_key not in self._priv_prefix_map:
            idx = len(self._priv_prefix_map) + 1
            third = ((idx - 1) % 250) + 1
            second = 240 + ((idx - 1) // 250) % 15
            self._priv_prefix_map[prefix_key] = f"10.{second}.{third}"
        return self._priv_prefix_map[prefix_key]

    def map_ipv4_text(self, text: str) -> str:
        # Identity mode uses the same vendor walkers but never invokes IP remapping.
        if self.options.mode != "full_anonymize" or not text:
            return text

        if _sanitize_native is not None:
            tokens = _sanitize_native.scan_ipv4_tokens(text)
            if tokens is not None:
                if not tokens:
                    return text
                parts_out: list[str] = []
                cursor = 0
                shift_priv = self.options.shift_private_ips
                for start, end, ip_str, cidr, a, b, c, d, is_priv in tokens:
                    if is_priv:
                        if not shift_priv:
                            continue
                        if ip_str not in self.mapping["private_ips"]:
                            base = self._next_private_prefix((a, b, c))
                            self.mapping["private_ips"][ip_str] = f"{base}.{d}"
                        self.counts["private_ips"] += 1
                        mapped = self.mapping["private_ips"][ip_str]
                    else:
                        if ip_str not in self.mapping["public_ips"]:
                            base = self._next_public_prefix((a, b, c))
                            self.mapping["public_ips"][ip_str] = f"{base}.{d}"
                        self.counts["public_ips"] += 1
                        mapped = self.mapping["public_ips"][ip_str]
                    parts_out.append(text[cursor:start])
                    parts_out.append(f"{mapped}/{cidr}" if cidr >= 0 else mapped)
                    cursor = end
                if cursor == 0:
                    return text
                parts_out.append(text[cursor:])
                return "".join(parts_out)

        def _repl(match: re.Match[str]) -> str:
            ip_str = match.group(1)
            cidr = match.group(2)
            parts = ip_str.split(".")
            if any(int(p) > 255 for p in parts):
                return match.group(0)
            if cidr is not None and int(cidr) > 32:
                return match.group(0)

            try:
                ip_obj = ipaddress.IPv4Address(ip_str)
            except ValueError:
                return match.group(0)

            if _is_ipv4_netmask(ip_obj):
                return match.group(0)
            if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
                return match.group(0)
            if int(ip_obj) >= _MULTICAST_START:
                return match.group(0)

            a, b, c, d = (int(p) for p in parts)
            if ip_obj.is_private:
                if not self.options.shift_private_ips:
                    return match.group(0)
                if ip_str not in self.mapping["private_ips"]:
                    base = self._next_private_prefix((a, b, c))
                    self.mapping["private_ips"][ip_str] = f"{base}.{d}"
                self.counts["private_ips"] += 1
                mapped = self.mapping["private_ips"][ip_str]
                return f"{mapped}/{cidr}" if cidr is not None else mapped

            if ip_obj in _CGNAT_NET:
                return match.group(0)
            if any(ip_obj in net for net in _DOC_NETS):
                return match.group(0)

            if ip_str not in self.mapping["public_ips"]:
                base = self._next_public_prefix((a, b, c))
                self.mapping["public_ips"][ip_str] = f"{base}.{d}"
            self.counts["public_ips"] += 1
            mapped = self.mapping["public_ips"][ip_str]
            return f"{mapped}/{cidr}" if cidr is not None else mapped

        return _IPV4_RE.sub(_repl, text)

    def map_domains_and_emails(self, text: str) -> str:
        if not text:
            return text

        out: str
        etokens = _sanitize_native.scan_email_tokens(text) if _sanitize_native is not None else None
        if etokens is not None:
            if not etokens:
                out = text
            else:
                parts_out: list[str] = []
                cursor = 0
                for start, end, full, dom in etokens:
                    if _is_allowlisted_domain(dom):
                        continue
                    if full not in self.mapping["domains"]:
                        idx = len(self.mapping["domains"]) + 1
                        self.mapping["domains"][full] = f"user-{idx:02d}@example.invalid"
                    self.counts["domains"] += 1
                    parts_out.append(text[cursor:start])
                    parts_out.append(self.mapping["domains"][full])
                    cursor = end
                if cursor == 0:
                    out = text
                else:
                    parts_out.append(text[cursor:])
                    out = "".join(parts_out)
        else:
            def _email_repl(match: re.Match[str]) -> str:
                full = match.group(0)
                dom = match.group(1)
                if _is_allowlisted_domain(dom):
                    return full
                if full not in self.mapping["domains"]:
                    idx = len(self.mapping["domains"]) + 1
                    self.mapping["domains"][full] = f"user-{idx:02d}@example.invalid"
                self.counts["domains"] += 1
                return self.mapping["domains"][full]

            out = _EMAIL_RE.sub(_email_repl, text)

        ftokens = _sanitize_native.scan_fqdn_tokens(out) if _sanitize_native is not None else None
        if ftokens is not None:
            if not ftokens:
                return out
            parts_out = []
            cursor = 0
            for start, end, fqdn in ftokens:
                if _is_allowlisted_domain(fqdn):
                    continue
                if fqdn not in self.mapping["domains"]:
                    idx = len(self.mapping["domains"]) + 1
                    self.mapping["domains"][fqdn] = f"host-{idx:02d}.corp.example.invalid"
                self.counts["domains"] += 1
                parts_out.append(out[cursor:start])
                parts_out.append(self.mapping["domains"][fqdn])
                cursor = end
            if cursor == 0:
                return out
            parts_out.append(out[cursor:])
            return "".join(parts_out)

        def _fqdn_repl(match: re.Match[str]) -> str:
            fqdn = match.group(0)
            if _is_allowlisted_domain(fqdn):
                return fqdn
            if fqdn not in self.mapping["domains"]:
                idx = len(self.mapping["domains"]) + 1
                self.mapping["domains"][fqdn] = f"host-{idx:02d}.corp.example.invalid"
            self.counts["domains"] += 1
            return self.mapping["domains"][fqdn]

        return _FQDN_RE.sub(_fqdn_repl, out)

    def pruned_mapping(self) -> dict[str, dict[str, str]]:
        return {k: v for k, v in self.mapping.items() if v}


def _count_unescaped_quotes(text: str) -> int:
    count = 0
    escaped = False
    for ch in text:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == '"':
            count += 1
    return count


def _is_fortigate_secret_key(key_name: str, raw_val: str) -> bool:
    key_low = key_name.lower()
    if re.match(r"^ENC\s+\S+", raw_val.strip()):
        return True
    classification = _classify_source_key(_normalize_source_key(key_name))
    if classification == 1:
        return False
    return key_low in _SECRET_KEYS_FG or classification == 2


def _sanitize_fortigate(text: str, options: SanitizeOptions, mapper: _DeterministicMapper) -> str:
    full = options.mode != "secrets_only"
    lines = text.splitlines()
    had_trailing_nl = text.endswith("\n")

    out_lines: list[str] = []
    config_stack: list[str] = []
    in_pem_key: str | None = None
    in_pem_indent = ""
    in_multiline_comment = False
    in_multiline_sensitive = False
    snmp_idx = 0

    identity_rewrites: dict[int, str | dict[str, str]] = {}
    identity_scope_warning = False
    if full:
        try:
            tree = FortiGateParser(FortiGateTokenizer(text)).parse()
            users: dict[tuple[str, str], str] = {}
            references = []

            def collect_config(node, vdom: str, parents: tuple[str, ...] = ()) -> None:
                path = " ".join((*parents, node.name))
                if node.name == "vdom":
                    for edit in node.edits:
                        for child in edit.children:
                            collect_config(child, edit.name)
                    return
                if path == "user local":
                    for edit in node.edits:
                        users[(vdom, edit.name)] = mapper.map_username(edit.name)
                        if edit.start_line_number is not None:
                            identity_rewrites[edit.start_line_number] = users[(vdom, edit.name)]
                if path in {"firewall policy", "firewall proxy-policy", "firewall auth-policy", "user group"}:
                    keys = {"member"} if path == "user group" else {"users"}
                    for edit in node.edits:
                        for command in edit.commands:
                            if command.operation not in {"set", "append", "unselect"} or command.key.lower() not in keys:
                                continue
                            references.append((vdom, command))
                for edit in node.edits:
                    for child in edit.children:
                        collect_config(child, vdom, (*parents, node.name))
                for child in node.children:
                    collect_config(child, vdom, parents)

            for config in tree.configs:
                collect_config(config, "root")
            for vdom, command in references:
                replacements = {value: users[(vdom, value)] for value in command.values if (vdom, value) in users}
                if replacements and command.line_number is not None:
                    identity_rewrites[command.line_number] = replacements
        except Exception:
            identity_scope_warning = True
    mapper.identity_scope_warning = identity_scope_warning

    def replace_reference_operands(line: str, replacements: dict[str, str]) -> str:
        token_re = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[^\s]+')

        def replace_token(match: re.Match[str]) -> str:
            token = match.group(0)
            quote = token[0] if token[:1] in {"\"", "'"} and token[-1:] == token[:1] else ""
            value = token[1:-1] if quote else token
            return f"{quote}{replacements.get(value, value)}{quote}"

        return token_re.sub(replace_token, line)

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        indent = line[: len(line) - len(line.lstrip())]

        replacement = identity_rewrites.get(line_no)
        if isinstance(replacement, str):
            edit_m = re.match(r'^(\s*)edit\s+(?:"([^"]+)"|(\S+))\s*$', line)
            if edit_m:
                line = f'{edit_m.group(1)}edit "{replacement}"'
                stripped = line.strip()
        elif isinstance(replacement, dict):
            line = replace_reference_operands(line, replacement)
            stripped = line.strip()

        if in_pem_key is not None:
            if "-----END " in line or (stripped.endswith('"') and not stripped.startswith("-----")):
                out_lines.append(f'{in_pem_indent}set {in_pem_key} "-----REDACTED PEM-----"')
                mapper.counts["certificates"] += 1
                in_pem_key = None
            continue

        if in_multiline_comment:
            if _count_unescaped_quotes(line) % 2 == 1:
                in_multiline_comment = False
            continue

        if in_multiline_sensitive:
            if _count_unescaped_quotes(line) % 2 == 1:
                in_multiline_sensitive = False
            continue

        if stripped.startswith("config "):
            config_stack.append(stripped[7:].strip())
        elif stripped == "end" and config_stack:
            config_stack.pop()

        current_section = config_stack[-1] if config_stack else ""

        if stripped.startswith("#"):
            if full and stripped.startswith("#serial_number="):
                sn_val = stripped.split("=", 1)[1].strip()
                masked_sn = mapper.map_serial(sn_val)
                out_lines.append(f"{indent}#serial_number={masked_sn}")
                continue
            if stripped.startswith("#config-version="):
                out_lines.append(line)
                continue
            new_line = line
            if full:
                new_line = mapper.apply_keywords(new_line)
                new_line = mapper.map_ipv4_text(new_line)
                new_line = mapper.map_domains_and_emails(new_line)
            out_lines.append(new_line)
            continue

        pem_m = re.match(r'^(\s*)set\s+(\S+)\s+"-----BEGIN\b', line)
        if pem_m and pem_m.group(2).lower() in _PEM_KEYS_FG:
            key_name = pem_m.group(2)
            if "-----END " in line and stripped.endswith('"'):
                out_lines.append(f'{pem_m.group(1)}set {key_name} "-----REDACTED PEM-----"')
                mapper.counts["certificates"] += 1
            else:
                in_pem_key = key_name
                in_pem_indent = pem_m.group(1)
            continue

        set_m = re.match(r"^(\s*)(set|append)\s+(\S+)\s+(.+)$", line)
        if set_m:
            s_indent, op, key_name, raw_val = set_m.group(1), set_m.group(2), set_m.group(3), set_m.group(4)
            key_low = key_name.lower()
            val_unquoted = raw_val.strip().strip('"')

            automation_payload = "system automation-action" in config_stack and (
                current_section != "system automation-action"
                or key_low in _AUTOMATION_PAYLOAD_KEYS_FG
                or (current_section == "http-headers" and key_low in {"key", "value"})
            )
            if _is_fortigate_secret_key(key_name, raw_val) or automation_payload:
                out_lines.append(f'{s_indent}{op} {key_name} "<REDACTED>"')
                if val_unquoted not in _REDACTED_VALUES:
                    mapper.counts["secrets"] += 1
                if _count_unescaped_quotes(raw_val) % 2 == 1:
                    in_multiline_sensitive = True
                continue

            if current_section == "system snmp community" and key_low == "name":
                snmp_idx += 1
                out_lines.append(f'{s_indent}{op} name "snmp-community-{snmp_idx:02d}"')
                if not val_unquoted.startswith("snmp-community-"):
                    mapper.counts["secrets"] += 1
                continue

            if full and key_low == "hostname":
                masked_host = mapper.map_hostname(val_unquoted)
                out_lines.append(f'{s_indent}{op} hostname "{masked_host}"')
                continue

            if full and key_low == "sn" and current_section in ("system global", ""):
                masked_sn = mapper.map_serial(val_unquoted)
                out_lines.append(f'{s_indent}{op} sn "{masked_sn}"')
                continue

            if full and options.mask_comments and key_low in ("comment", "comments"):
                out_lines.append(f'{s_indent}{op} {key_name} "[REDACTED]"')
                mapper.counts["comments"] += 1
                if _count_unescaped_quotes(raw_val) % 2 == 1:
                    in_multiline_comment = True
                continue

        if full and current_section in ("system admin", "user local") and line_no not in identity_rewrites:
            edit_m = re.match(r'^(\s*)edit\s+"([^"]+)"\s*$', line)
            if edit_m:
                e_indent, uname = edit_m.group(1), edit_m.group(2)
                masked_user = mapper.map_username(uname)
                out_lines.append(f'{e_indent}edit "{masked_user}"')
                continue

        new_line = line
        if full:
            new_line = mapper.apply_keywords(new_line)
            new_line = mapper.map_ipv4_text(new_line)
            new_line = mapper.map_domains_and_emails(new_line)
        out_lines.append(new_line)

    result_text = "\n".join(out_lines)
    if had_trailing_nl:
        result_text += "\n"
    return result_text


def _sanitize_paloalto(text: str, options: SanitizeOptions, mapper: _DeterministicMapper) -> str:
    reject_unsafe_xml_declarations(text)
    full = options.mode != "secrets_only"
    root = ET.fromstring(text)

    admin_user_entries: set[int] = set()
    for users_el in root.findall(".//mgt-config/users"):
        for entry in users_el.findall("entry"):
            admin_user_entries.add(id(entry))

    stack: list[tuple[ET.Element, tuple[str, ...]]] = [(root, ())]
    while stack:
        elem, ancestors = stack.pop()
        tag_raw = elem.tag or ""
        tag_local = tag_raw.split("}")[-1]
        tag_low = tag_local.lower()

        is_container = (
            tag_low in {"auto-key", "manual-key"}
            and len(ancestors) >= 2
            and ancestors[-1] == "entry"
            and ancestors[-2] == "ipsec"
            and not (elem.text or "").strip()
        )
        is_meta = _is_metadata_node(elem, ancestors)

        if full and id(elem) in admin_user_entries:
            uname = elem.get("name", "")
            if uname:
                elem.set("name", mapper.map_username(uname))

        if full and "name" in elem.attrib:
            name_val = elem.attrib["name"]
            if name_val and name_val.lower() not in _BUILTIN_PA_NAMES:
                new_name = mapper.apply_keywords(name_val)
                new_name = mapper.map_ipv4_text(new_name)
                if not _is_allowlisted_domain(new_name):
                    new_name = mapper.map_domains_and_emails(new_name)
                elem.attrib["name"] = new_name

        if elem.attrib:
            for attr_key, attr_val in tuple(elem.attrib.items()):
                if attr_key != "name" and is_sensitive_key(attr_key):
                    elem.set(attr_key, "<REDACTED>")
                    if attr_val not in _REDACTED_VALUES:
                        mapper.counts["secrets"] += 1

        if elem.text is not None and elem.text.strip() and not is_meta and not is_container:
            txt = elem.text
            is_pem_payload = "-----BEGIN" in txt and (tag_low in _PEM_TAGS_PA or len(elem) == 0)
            is_secret_leaf = len(elem) == 0 and (
                tag_low in _SECRET_TAGS_PA or is_sensitive_key(tag_low)
            )
            if is_pem_payload:
                elem.text = "-----REDACTED PEM-----"
                mapper.counts["certificates"] += 1
            elif is_secret_leaf:
                elem.text = "<REDACTED>"
                if txt.strip() not in _REDACTED_VALUES:
                    mapper.counts["secrets"] += 1
            elif full:
                if tag_low == "hostname":
                    elem.text = mapper.map_hostname(txt)
                elif tag_low == "serial":
                    elem.text = mapper.map_serial(txt)
                elif options.mask_comments and tag_low == "description":
                    elem.text = "[REDACTED]"
                    mapper.counts["comments"] += 1
                else:
                    updated = mapper.apply_keywords(txt)
                    updated = mapper.map_ipv4_text(updated)
                    updated = mapper.map_domains_and_emails(updated)
                    elem.text = updated

        if len(elem):
            child_ancestors = (*ancestors, tag_local)
            for child in reversed(elem):
                stack.append((child, child_ancestors))

    return ET.tostring(root, encoding="unicode", xml_declaration=True) + "\n"


_ASA_BUILTIN_TUNNEL_GROUPS = frozenset({"defaultragroup", "defaultwebvpngroup", "defaultl2lgroup"})
_ASA_HEX_LINE_RE = re.compile(r"^\s*[0-9a-fA-F]{8}(?:\s+[0-9a-fA-F]{8})*\s*$")


def _sanitize_cisco_asa(text: str, options: SanitizeOptions, mapper: _DeterministicMapper) -> str:
    """Two-mode syntax-preserving sanitizer for Cisco ASA CLI configurations."""
    prior_redacted = text.count("[REDACTED]")
    redacted = sanitize_cisco_asa_source(text)

    # Also redact Cryptochecksum and inline aaa-server host keys not caught by submode key rule.
    redacted = re.sub(r"(?im)^(\s*Cryptochecksum\s*:\s*)(\S+)", r"\1[REDACTED]", redacted)
    redacted = re.sub(
        r"(?im)^(\s*aaa-server\s+\S+\s+\([^)]+\)\s+host\s+\S+\s+(?:\S+\s+)*?key\s+)(\"[^\"]*\"|'[^']*'|\S+)",
        r"\1[REDACTED]",
        redacted,
    )

    new_redacted = max(0, redacted.count("[REDACTED]") - prior_redacted)
    mapper.counts["secrets"] += new_redacted

    # Redact PEM private keys / certificates and ASA crypto ca certificate hex chains.
    lines_out: list[str] = []
    in_pem = False
    in_cert_hex = False
    for raw_line in redacted.splitlines(keepends=True):
        body = raw_line.rstrip("\r\n")
        ending = raw_line[len(body):]
        stripped = body.strip()

        if in_pem:
            if re.search(r"-----END [A-Z0-9 ]+-----", stripped):
                in_pem = False
                lines_out.append("[REDACTED_CERTIFICATE_BLOCK]" + ending)
                mapper.counts["certificates"] += 1
            continue
        if re.search(r"-----BEGIN [A-Z0-9 ]+-----", stripped):
            in_pem = True
            continue

        if in_cert_hex:
            if stripped.lower() == "quit":
                in_cert_hex = False
                lines_out.append("  [REDACTED_CERTIFICATE_BLOCK]" + ending)
                lines_out.append(body + ending)
                mapper.counts["certificates"] += 1
            elif _ASA_HEX_LINE_RE.match(body):
                continue
            else:
                in_cert_hex = False
                lines_out.append("  [REDACTED_CERTIFICATE_BLOCK]" + ending)
                mapper.counts["certificates"] += 1
                lines_out.append(body + ending)
            continue

        if re.match(r"^\s*certificate\s+(?:ca\s+)?[0-9a-fA-F]+\s*$", stripped, re.IGNORECASE):
            lines_out.append(body + ending)
            in_cert_hex = True
            continue

        lines_out.append(body + ending)

    if in_pem or in_cert_hex:
        lines_out.append("[REDACTED_CERTIFICATE_BLOCK]\n")
        mapper.counts["certificates"] += 1

    stage1 = "".join(lines_out)
    if options.mode == "secrets_only":
        return stage1

    # Identifier anonymization; IPv4 mapping is enabled only in Full mode.
    anon_lines: list[str] = []
    for raw_line in stage1.splitlines(keepends=True):
        body = raw_line.rstrip("\r\n")
        ending = raw_line[len(body):]

        m_host = re.match(r"^(\s*hostname\s+)(\S+)(.*)$", body, re.IGNORECASE)
        if m_host:
            mapped_h = mapper.map_hostname(m_host.group(2))
            body = f"{m_host.group(1)}{mapped_h}{m_host.group(3)}"
            anon_lines.append(mapper.apply_keywords(body) + ending)
            continue

        m_user = re.match(r"^(\s*username\s+)(\S+)(\s+.*)$", body, re.IGNORECASE)
        if m_user:
            mapped_u = mapper.map_username(m_user.group(2))
            rest = mapper.map_ipv4_text(mapper.map_domains_and_emails(mapper.apply_keywords(m_user.group(3))))
            anon_lines.append(f"{m_user.group(1)}{mapped_u}{rest}" + ending)
            continue

        m_tg = re.match(r"^(\s*tunnel-group\s+)(\S+)(\s+.*)$", body, re.IGNORECASE)
        if m_tg:
            tg_name = m_tg.group(2)
            if tg_name.lower() not in _ASA_BUILTIN_TUNNEL_GROUPS:
                if _IPV4_RE.fullmatch(tg_name):
                    tg_name = mapper.map_ipv4_text(tg_name)
                else:
                    tg_name = mapper.map_domains_and_emails(mapper.apply_keywords(tg_name))
            rest = mapper.map_ipv4_text(mapper.map_domains_and_emails(mapper.apply_keywords(m_tg.group(3))))
            anon_lines.append(f"{m_tg.group(1)}{tg_name}{rest}" + ending)
            continue

        if options.mask_comments:
            m_rem = re.match(r"^(\s*(?:access-list\s+\S+\s+remark|remark|description)\s+)(.+)$", body, re.IGNORECASE)
            if m_rem:
                mapper.counts["comments"] += 1
                anon_lines.append(f"{m_rem.group(1)}[COMMENT_REDACTED]" + ending)
                continue
            m_bang = re.match(r"^(\s*!\s+)(.+)$", body)
            if m_bang:
                mapper.counts["comments"] += 1
                anon_lines.append(f"{m_bang.group(1)}[COMMENT_REDACTED]" + ending)
                continue

        body = mapper.map_ipv4_text(body)
        body = mapper.map_domains_and_emails(body)
        body = mapper.apply_keywords(body)
        anon_lines.append(body + ending)

    return "".join(anon_lines)


def _post_verify(
    vendor: str, sanitized_text: str, options: SanitizeOptions, mapper: _DeterministicMapper
) -> tuple[bool, list[str]]:
    warnings: list[str] = []

    if re.search(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----", sanitized_text):
        warnings.append("Private key PEM header still detected in sanitized output.")
    if re.search(r"\bENC\s+[A-Za-z0-9+/=]{16,}", sanitized_text):
        warnings.append("Unredacted FortiGate ENC secret blob detected in sanitized output.")

    if options.mode != "secrets_only":
        for kw in mapper._sorted_keywords:
            if re.search(re.escape(kw), sanitized_text, re.IGNORECASE):
                warnings.append(f"Custom keyword '{kw}' still appears in sanitized output.")

    parser_valid = True
    try:
        if vendor == "palo_alto":
            reject_unsafe_xml_declarations(sanitized_text)
            ET.fromstring(sanitized_text)
        elif vendor == "cisco_asa":
            scan_cisco_asa_sections(sanitized_text)
        else:
            FortiGateParser(FortiGateTokenizer(sanitized_text)).parse()
    except Exception as exc:
        parser_valid = False
        warnings.append(f"Sanitized output parser verification failed: {exc}")

    return parser_valid, warnings


def build_sanitized_diff(
    original_text: str,
    sanitized_text: str,
    *,
    fromfile: str = "original",
    tofile: str = "sanitized",
    max_scan_lines: int = 3000,
    max_diff_lines: int = 400,
) -> tuple[list[str], bool]:
    """Build a bounded unified diff between original and sanitized configuration text."""
    orig_lines = original_text.splitlines()
    san_lines = sanitized_text.splitlines()
    truncated = len(orig_lines) > max_scan_lines or len(san_lines) > max_scan_lines
    diff_iter = difflib.unified_diff(
        orig_lines[:max_scan_lines],
        san_lines[:max_scan_lines],
        fromfile=fromfile,
        tofile=tofile,
        lineterm="",
    )
    diff_lines: list[str] = []
    for line in diff_iter:
        if len(diff_lines) >= max_diff_lines:
            truncated = True
            break
        diff_lines.append(line)
    return diff_lines, truncated


def sanitize_config(
    text: str,
    options: SanitizeOptions,
    *,
    filename: str = "",
    vendor: str | None = None,
) -> SanitizeResult:
    """Sanitize a FortiGate CLI or Palo Alto XML configuration in memory."""
    if options.mode not in ("secrets_only", "identifiers_only", "full_anonymize"):
        raise ValueError(f"Unsupported sanitize mode: {options.mode}")
    if options.mode == "identifiers_only":
        # This preset always masks supported comments and preserves IPs, even if
        # an older caller supplies contradictory legacy Full-mode switches.
        options = replace(options, shift_private_ips=False, mask_comments=True)

    normalized_vendor = normalize_sanitizer_vendor(vendor) if vendor else None
    detected_vendor = normalized_vendor or detect_config_vendor(text, filename)
    mapper = _DeterministicMapper(options)

    if detected_vendor == "palo_alto":
        sanitized_text = _sanitize_paloalto(text, options, mapper)
    elif detected_vendor == "cisco_asa":
        sanitized_text = _sanitize_cisco_asa(text, options, mapper)
    else:
        sanitized_text = _sanitize_fortigate(text, options, mapper)

    parser_valid, warnings = _post_verify(detected_vendor, sanitized_text, options, mapper)
    if detected_vendor == "fortigate" and getattr(mapper, "identity_scope_warning", False):
        warnings.append("FortiGate scope could not be established; local-user identities were not rewritten.")

    return SanitizeResult(
        vendor=detected_vendor,
        mode=options.mode,
        sanitized_text=sanitized_text,
        counts=mapper.counts,
        mapping=mapper.pruned_mapping(),
        warnings=warnings,
        parser_valid=parser_valid,
    )
