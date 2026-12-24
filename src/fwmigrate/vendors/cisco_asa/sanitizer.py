"""Syntax-preserving redaction for Cisco ASA native configuration text."""

from __future__ import annotations

import re

_REDACTED = "[REDACTED]"


def _replace_argument(line: str, pattern: str) -> str:
    def replace(match):
        token = match.group(2)
        if _REDACTED in token:
            return match.group(0)
        if token.startswith(('"', "'")) and token[-1:] == token[:1]:
            token = token[0] + _REDACTED + token[0]
        else:
            token = _REDACTED
        return match.group(1) + token

    return re.sub(pattern, replace, line, flags=re.I)


def sanitize_cisco_asa_source(text: str) -> str:
    """Redact documented secret operands while keeping ASA command structure."""
    out = []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        # ASA local and enable credentials, including encrypted/hash variants.
        body = _replace_argument(body, r"(^\s*username\s+\S+\s+(?:password|secret)\s+(?:\d+\s+)?)(\"[^\"]*\"|'[^']*'|\S+)")
        body = _replace_argument(body, r"(^\s*enable\s+(?:password|secret)\s+(?:\d+\s+)?)(\"[^\"]*\"|'[^']*'|\S+)")
        # AAA server shared keys and named server-group credentials.
        body = _replace_argument(body, r"(^\s*(?:key|ldap-login-password|bind-password)\s+)(\"[^\"]*\"|'[^']*'|\S+)")
        body = _replace_argument(body, r"(^\s*(?:password|passwd)\s+)(\"[^\"]*\"|'[^']*'|\S+)")
        # VPN pre-shared keys, tunnel-group passwords and webvpn passwords.
        body = _replace_argument(body, r"(^\s*(?:crypto\s+)?(?:ikev1 pre-shared-key|ikev2 remote-authentication pre-shared-key|ikev2 local-authentication pre-shared-key|pre-shared-key)\s+(?:\d+\s+)?)(\"[^\"]*\"|'[^']*'|\S+)")
        # Failover authentication key and SNMP community/user authentication material.
        body = _replace_argument(body, r"(^\s*failover\s+key\s+(?:\d+\s+)?)(\"[^\"]*\"|'[^']*'|\S+)")
        body = _replace_argument(body, r"(^\s*snmp-server\s+community\s+)(\"[^\"]*\"|'[^']*'|\S+)")
        body = _replace_argument(body, r"(^\s*snmp-server\s+user\s+\S+\s+\S+\s+(?:v3\s+)?auth\s+\S+\s+)(\"[^\"]*\"|'[^']*'|\S+)")
        body = _replace_argument(body, r"(^\s*snmp-server\s+user\s+\S+\s+\S+\s+(?:v3\s+)?(?:auth\s+\S+\s+\S+\s+)?priv\s+\S+(?:\s+\d+)?\s+)(\"[^\"]*\"|'[^']*'|\S+)")
        # NTP authentication keys.
        body = _replace_argument(body, r"(^\s*ntp\s+authentication-key\s+\d+\s+\S+\s+)(\"[^\"]*\"|'[^']*'|\S+)")
        # Context config-url can embed credentials in URLs or user:password@host.
        body = re.sub(r"(?i)(^\s*config-url\s+)(\S+)", lambda m: m.group(1) + re.sub(r"(://[^:/@]+:)[^@/]+(@)", rf"\1{_REDACTED}\2", m.group(2)), body)
        out.append(body + ending)
    return "".join(out)
