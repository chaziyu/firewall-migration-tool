"""Helpers for preserving and sanitizing Juniper SRX source evidence."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Sequence
from fwmigrate.sanitization.secret_redaction import sanitize_raw_text


_SENSITIVE_KEYWORDS = {
    "pre-shared-key",
    "encrypted-password",
    "plain-text-password",
    "simple-password",
    "authentication-key",
    "privacy-key",
    "auth-password",
    "priv-password",
    "authentication-password",
    "privacy-password",
    "community",
    "secret",
    "shared-secret",
    "chap-secret",
    "pap-password",
    "bind-password",
    "login-password",
    "password-hash",
    "password",
    "passwd",
    "private-key",
    "token",
    "api-key",
    "radius-secret",
    "tacacs-secret",
    "ike-user-type",
    "md5-password",
    "sha-password",
    "master-key",
    "passphrase",
}

_SENSITIVE_KEY_SET = {
    "pre_shared_key",
    "encrypted_password",
    "plain_text_password",
    "simple_password",
    "authentication_key",
    "privacy_key",
    "auth_password",
    "priv_password",
    "authentication_password",
    "privacy_password",
    "community",
    "secret",
    "shared_secret",
    "chap_secret",
    "pap_password",
    "bind_password",
    "login_password",
    "password_hash",
    "password",
    "passwd",
    "private_key",
    "token",
    "api_key",
    "radius_secret",
    "tacacs_secret",
    "ike_user_type",
    "md5_password",
    "sha_password",
    "master_key",
    "passphrase",
}

_SENSITIVE_SUB_KEYS = {
    "ascii",
    "ascii-text",
    "hexadecimal",
    "text",
    "plain-text",
    "encrypted",
    "hash",
    "md5",
    "sha",
    "sha-256",
}

_FREE_TEXT_KEYS = {
    "description",
    "comment",
    "message",
    "system-message",
    "syslog",
    "announcement",
}

_DECLARATION_KEYWORDS = {
    "address",
    "address-set",
    "application",
    "application-set",
    "policy",
    "zone",
    "security-zone",
    "rule",
    "rule-set",
    "pool",
    "gateway",
    "proposal",
    "scheduler",
    "interface",
    "unit",
    "logical-systems",
    "routing-instances",
    "instance",
}


def _is_in_identifier_list_context(tokens: Sequence[str], idx: int) -> bool:
    """
    Check if tokens[idx] is an item inside an identifier list/set context:
    e.g. address-set <name> address [ ... ]
         application-set <name> application [ ... ]
         security-zone <name> interfaces [ ... ]
         match source-address/destination-address/application [ ... ]
    """
    # Look backwards from idx (skipping '[')
    p = idx - 1
    while p >= 0 and tokens[p] in ("[", "]"):
        p -= 1
    if p < 0:
        return False

    tok_p = tokens[p].lower()
    if tok_p in ("address", "address-set", "application", "application-set", "interfaces", "source-address", "destination-address"):
        if p >= 2:
            prev2 = tokens[p - 2].lower()
            if prev2 in ("address-set", "application-set", "security-zone", "zone"):
                return True
        if p >= 1:
            prev1 = tokens[p - 1].lower()
            if prev1 in ("match", "interfaces"):
                return True

    # Check if enclosed inside [ ... ]
    bracket_depth = 0
    open_bracket_pos = -1
    for k in range(idx - 1, -1, -1):
        if tokens[k] == "]":
            bracket_depth += 1
        elif tokens[k] == "[":
            if bracket_depth == 0:
                open_bracket_pos = k
                break
            else:
                bracket_depth -= 1

    if open_bracket_pos > 0:
        lead_tok = tokens[open_bracket_pos - 1].lower()
        if lead_tok in ("address", "address-set", "application", "application-set", "interfaces", "source-address", "destination-address"):
            if open_bracket_pos >= 3:
                prev_decl = tokens[open_bracket_pos - 3].lower()
                if prev_decl in ("address-set", "application-set", "security-zone", "zone"):
                    return True
            if open_bracket_pos >= 2:
                prev_decl = tokens[open_bracket_pos - 2].lower()
                if prev_decl in ("match", "interfaces"):
                    return True

    return False


def _is_ntp_key_id(tokens: Sequence[str], idx: int, lowered: Sequence[str] | None = None,
                   server_index: int = -1) -> bool:
    if lowered is None:
        lowered = [token.lower() for token in tokens]
        server_index = lowered.index("server") if "server" in lowered else -1
    return (idx + 1 < len(tokens) and lowered[:3] == ["set", "system", "ntp"]
            and server_index >= 0 and idx > server_index + 1
            and lowered[idx] == "key")


def sanitize_tokens(tokens: Sequence[str]) -> List[str]:
    """
    Sanitize token list by redacting sensitive values following sensitive keyword tokens.
    Token-aware and declaration-position aware (e.g. object named 'password' or 'community-web'
    will not trigger redaction of subsequent tokens).
    """
    sanitized: List[str] = []
    redact_next = False
    skip_sub_keyword = False
    in_secret_bracket_list = False
    lowered_tokens = [token.lower() for token in tokens]
    is_ntp_command = lowered_tokens[:3] == ["set", "system", "ntp"]
    try:
        ntp_server_index = lowered_tokens.index("server") if is_ntp_command else -1
    except ValueError:
        ntp_server_index = -1
    has_ntp_authentication_key = is_ntp_command and "authentication-key" in lowered_tokens

    for i, token in enumerate(tokens):
        token_lower = lowered_tokens[i]

        if in_secret_bracket_list:
            if token == "]":
                in_secret_bracket_list = False
                sanitized.append(token)
            else:
                sanitized.append("[REDACTED]")
            continue

        if redact_next:
            if token.strip().upper() in {"ACCESS-DENIED", "[ACCESS-DENIED]"}:
                sanitized.append("[ACCESS-DENIED]")
                redact_next = False
                skip_sub_keyword = False
                continue
            if token == "[":
                in_secret_bracket_list = True
                redact_next = False
                sanitized.append(token)
                continue
            if token_lower in _SENSITIVE_SUB_KEYS and not skip_sub_keyword:
                # e.g. pre-shared-key ascii-text <secret>
                sanitized.append(token)
                skip_sub_keyword = True
                continue
            sanitized.append("[REDACTED]")
            redact_next = False
            skip_sub_keyword = False
            continue

        sanitized.append(token)

        prev_token_lower = lowered_tokens[i - 1] if i > 0 else ""
        if prev_token_lower in _DECLARATION_KEYWORDS or prev_token_lower in _FREE_TEXT_KEYS:
            continue

        if _is_in_identifier_list_context(tokens, i):
            continue

        if _is_ntp_key_id(tokens, i, lowered_tokens, ntp_server_index):
            continue

        if token_lower == "authentication-key" and is_ntp_command:
            continue
        if token_lower == "value" and has_ntp_authentication_key:
            redact_next = True
            continue

        if token_lower in _SENSITIVE_KEYWORDS:
            redact_next = True
            skip_sub_keyword = False

    return sanitized


def sanitize_junos_command(tokens: Sequence[str]) -> str:
    """Format sanitized tokens into a safe display-set command line."""
    sanitized = sanitize_tokens(tokens)
    parts: List[str] = []
    for t in sanitized:
        if any(char.isspace() for char in t) or any(marker in t for marker in ('"', "'", "#", "/*", "*/", "\\")) or not t:
            parts.append(json.dumps(t, ensure_ascii=False))
        else:
            parts.append(t)
    return " ".join(parts)


def sanitize_junos_source_text(content: str) -> str:
    """Redact credential spans without rewriting source syntax or line numbers."""
    from .hierarchy_parser import hierarchy_commands, looks_hierarchical
    from .syntax import lex_junos
    from .transcript import clean_junos_transcript

    content = clean_junos_transcript(content)
    replacements = {}
    hierarchical = looks_hierarchical(content)

    def redact(tokens, prefix=()):
        values = [*prefix, *(token.value for token in tokens)]
        safe = sanitize_tokens(values)[len(prefix):]
        for token, value in zip(tokens, safe):
            if value != token.value:
                replacements[(token.start, token.end)] = f'"{value}"' if hierarchical else value

    if hierarchical:
        for command in hierarchy_commands(content):
            redact(command.path, (command.operation,))
        for token in lex_junos(content):
            if token.kind == "comment":
                replacements[(token.start, token.end)] = sanitize_raw_text(token.value)
    else:
        command = []
        for token in lex_junos(content, hierarchical=False):
            if token.kind == "comment":
                replacements[(token.start, token.end)] = sanitize_raw_text(token.value)
                # A multiline comment also separates display-set commands.
                if "\n" in token.value:
                    redact(command)
                    command = []
            elif token.kind == "newline":
                redact(command)
                command = []
            else:
                command.append(token)
        redact(command)
    for (start, end), value in sorted(replacements.items(), reverse=True):
        content = content[:start] + value + content[end:]
    return content


def is_sensitive_key(key: str) -> bool:
    """Check if key or its tokenized segments represent sensitive credential fields."""
    norm = str(key).lower().replace("-", "_")
    if norm in _SENSITIVE_KEY_SET:
        return True
    parts = norm.split("_")
    if any(p in (
        "password", "passwd", "secret", "pre_shared_key", "private_key",
        "api_key", "passphrase", "shared_secret", "chap_secret",
        "pap_password", "bind_password", "login_password", "password_hash",
    ) for p in parts):
        return True
    if norm == "community" or norm.endswith("_community"):
        return True
    return False


def sanitize_source_attributes(attributes: Mapping[str, Any]) -> Dict[str, Any]:
    """Retain Juniper source fields while redacting credentials or secret-like values."""
    sanitized: Dict[str, Any] = {}
    for key, value in attributes.items():
        normalized_key = str(key).lower().replace("-", "_")
        if is_sensitive_key(key):
            sanitized[normalized_key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[normalized_key] = sanitize_source_attributes(value)
        elif normalized_key == "tokens" and isinstance(value, list) and all(isinstance(token, str) for token in value):
            sanitized[normalized_key] = sanitize_tokens(value)
        elif isinstance(value, list):
            sanitized[normalized_key] = [
                sanitize_source_attributes(v) if isinstance(v, dict) else v
                for v in value
            ]
        else:
            sanitized[normalized_key] = value
    return sanitized


def has_access_denied_token(tokens: Sequence[str]) -> bool:
    """
    Detect if any token structurally matches JunOS ACCESS-DENIED placeholder.
    Excludes free-text positions like description/comment to avoid false positives.
    """
    for i, token in enumerate(tokens):
        if token.strip().upper() == "ACCESS-DENIED":
            # If the preceding token is a known free-text keyword, ignore
            if i > 0 and tokens[i - 1].lower() in _FREE_TEXT_KEYS:
                continue
            return True
    return False

