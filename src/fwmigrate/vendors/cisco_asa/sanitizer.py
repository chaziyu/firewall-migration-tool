"""Syntax-preserving redaction for Cisco ASA native configuration text."""

from __future__ import annotations

import re

_REDACTED = "[REDACTED]"

# Fast C-level pre-filter: if none of these keywords appear anywhere in the
# text, none of the ASA redaction patterns below can match.
_SECRET_HINT_RE = re.compile(
    r"password|secret|passwd|pre-shared-key|failover|community|add-command|config-url|auto-import|authentication-key|\bkey\b|\bauth\b|\bpriv\b|destination\s+address\s+http",
    re.IGNORECASE,
)

_SNMP_USER = r"^\s*(?:no\s+)?snmp-server\s+user\s+\S+\s+\S+\s+(?:v3\s+)?(?:engineid\s+\S+\s+)?(?:encrypted\s+)?"
_ARGUMENT_PATTERNS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"(^\s*username\s+\S+\s+(?:password|secret)\s+(?:\d+\s+)?)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*enable\s+(?:password|secret)\s+(?:\d+\s+)?)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*(?:key|ldap-login-password|bind-password)\s+)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*(?:password|passwd)\s+)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*(?:crypto\s+)?(?:ikev1 pre-shared-key|ikev2 remote-authentication pre-shared-key|ikev2 local-authentication pre-shared-key|pre-shared-key)\s+(?:(?:0|7|hex|ascii|encrypted)\s+)?)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*crypto\s+(?:map|dynamic-map)\s+\S+\s+\d+\s+set\s+(?:ikev[12]\s+(?:(?:local|remote)-authentication\s+)?)?pre-shared-key\s+(?:(?:0|7|hex|ascii|encrypted)\s+)?)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*failover\s+key\s+(?:\d+\s+)?)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*snmp-server\s+community\s+)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*(?:no\s+)?snmp-server\s+host\s+.*?\bcommunity\s+(?:[08]\s+)?)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(" + _SNMP_USER + r"auth\s+\S+\s+)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(" + _SNMP_USER + r"(?:auth\s+\S+\s+\S+\s+)?priv\s+\S+(?:\s+\d+)?\s+)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*(?:no\s+)?wccp\s+\S+\s+[^\r\n]*?\bpassword\s+)(\"[^\"]*\"|'[^']*'|\S+)",
        r"(^\s*ntp\s+authentication-key\s+\d+\s+\S+\s+)(\"[^\"]*\"|'[^']*'|\S+)",
    )
)
_VPDN_PASS_RE = re.compile(r"^(\s*vpdn\s+username\s+\S+\s+password\s+).*$", re.IGNORECASE)
_ADD_CMD_RE = re.compile(r"^(\s*add-command\s+).*$", re.IGNORECASE)
_CONFIG_URL_RE = re.compile(r"(^\s*config-url\s+)(\S+)", re.IGNORECASE)
_CONFIG_URL_CRED_RE = re.compile(r"(://[^:/@]+:)[^@/]+(@)")
_HTTP_CRED_LINE_RE = re.compile(r"^\s*(?:(?:no\s+)?auto-import\b|destination\s+address\s+http\b)", re.IGNORECASE)
_HTTP_USERINFO_RE = re.compile(r"(https?://)[^/\s@]+@", re.IGNORECASE)
_HTTP_QUERY_RE = re.compile(r"(https?://[^\s?#]+)[?#][^\s]*", re.IGNORECASE)


def _replace_argument(line: str, pattern: re.Pattern[str]) -> str:
    def replace(match):
        token = match.group(2)
        if _REDACTED in token:
            return match.group(0)
        if token.startswith(('"', "'")) and token[-1:] == token[:1]:
            token = token[0] + _REDACTED + token[0]
        else:
            token = _REDACTED
        return match.group(1) + token

    return pattern.sub(replace, line)


def sanitize_cisco_asa_source(text: str) -> str:
    """Redact documented secret operands while keeping ASA command structure."""
    if not text or not _SECRET_HINT_RE.search(text):
        return text
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        if not _SECRET_HINT_RE.search(body):
            out.append(line)
            continue
        for pattern in _ARGUMENT_PATTERNS:
            body = _replace_argument(body, pattern)
        body = _VPDN_PASS_RE.sub(
            lambda m: m.group(1) + _REDACTED + (" encrypted" if m.group(0).lower().endswith(" encrypted") else ""),
            body,
        )
        body = _ADD_CMD_RE.sub(r"\1[REDACTED]", body)
        body = _CONFIG_URL_RE.sub(
            lambda m: m.group(1) + _CONFIG_URL_CRED_RE.sub(rf"\1{_REDACTED}\2", m.group(2)),
            body,
        )
        if _HTTP_CRED_LINE_RE.match(body):
            body = _HTTP_USERINFO_RE.sub(rf"\1{_REDACTED}@", body)
            body = _HTTP_QUERY_RE.sub(rf"\1?{_REDACTED}", body)
        out.append(body + ending)
    return "".join(out)
