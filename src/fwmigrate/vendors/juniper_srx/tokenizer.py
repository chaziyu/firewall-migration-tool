"""Syntax tokenizer for Juniper JunOS display-set configuration."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import shlex
import sys
from typing import List, Optional, Sequence

from fwmigrate.extraction.models import ExtractionStatus
from fwmigrate.native_runtime import load_extension
from fwmigrate.vendors.juniper_srx.extraction import (
    has_access_denied_token,
    sanitize_junos_command,
    sanitize_tokens,
)

_juniper_native = load_extension("fwmigrate.vendors.juniper_srx._juniper_native")


class JunosOperation(str, Enum):
    SET = "set"
    ACTIVATE = "activate"
    DEACTIVATE = "deactivate"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class JunosCommand:
    operation: JunosOperation
    tokens: List[str] = field(default_factory=list)
    raw_sanitized: str = ""
    line_number: int = 0
    normalized_line_number: Optional[int] = None
    consumed: bool = False
    handler: Optional[str] = None
    parse_error: Optional[str] = None
    extraction_status: Optional[ExtractionStatus] = None
    requires_manual_review: bool = False
    access_denied: bool = False
    consumed_tokens: Optional[int] = None
    remaining_tokens: List[str] = field(default_factory=list)
    source_group: Optional[str] = None
    source_group_path: Optional[tuple[str, ...]] = None
    source_group_chain: List[str] = field(default_factory=list)
    target_path: Optional[tuple[str, ...]] = None
    group_resolution: Optional[str] = None
    group_recursion_depth: int = 0
    group_priority: int = 0
    group_list_priority: int = 0
    group_application_depth: int = 0
    hierarchy_depth: int = 0
    source_order: int = 0
    candidate_records: List[dict] = field(default_factory=list)
    synthetic: bool = False
    original_tokens: Optional[List[str]] = None
    normalized_tokens: Optional[List[str]] = None
    context_type: Optional[str] = None
    context_name: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.operation, JunosOperation):
            self.operation = JunosOperation(self.operation)

    @property
    def context(self):
        from fwmigrate.vendors.juniper_srx.model import JuniperConfigContext, JuniperContextType

        if self.context_type is None:
            return None
        kind = JuniperContextType(self.context_type)
        return JuniperConfigContext(kind, None if kind is JuniperContextType.ROOT else self.context_name)

    def to_sanitized_copy(self) -> JunosCommand:
        """Return a copy of JunosCommand with tokens sanitized."""
        return JunosCommand(
            operation=self.operation,
            tokens=sanitize_tokens(self.tokens),
            raw_sanitized=self.raw_sanitized,
            line_number=self.line_number,
            normalized_line_number=self.normalized_line_number,
            consumed=self.consumed,
            handler=self.handler,
            parse_error=self.parse_error,
            extraction_status=self.extraction_status,
            requires_manual_review=self.requires_manual_review,
            access_denied=self.access_denied,
            consumed_tokens=self.consumed_tokens,
            remaining_tokens=sanitize_tokens(self.remaining_tokens),
            source_group=self.source_group,
            source_group_path=self.source_group_path,
            source_group_chain=list(self.source_group_chain),
            target_path=self.target_path,
            group_resolution=self.group_resolution,
            group_recursion_depth=self.group_recursion_depth,
            group_priority=self.group_priority,
            group_list_priority=self.group_list_priority,
            group_application_depth=self.group_application_depth,
            hierarchy_depth=self.hierarchy_depth,
            source_order=self.source_order,
            candidate_records=list(self.candidate_records),
            synthetic=self.synthetic,
            original_tokens=sanitize_tokens(self.original_tokens or self.tokens),
            normalized_tokens=sanitize_tokens(self.normalized_tokens or self.tokens),
            context_type=self.context_type,
            context_name=self.context_name,
        )


def extract_value_list(tokens: Sequence[str]) -> List[str]:
    """
    Extract values from tokens that might be enclosed in JunOS bracket list syntax: [ v1 v2 ... ]
    or single values.
    """
    if not tokens:
        return []
    toks = list(tokens)
    if toks[0] == "[" and toks[-1] == "]":
        return toks[1:-1]
    if toks[0].startswith("[") and toks[0] != "[":
        toks[0] = toks[0][1:]
    if toks[-1].endswith("]") and toks[-1] != "]":
        toks[-1] = toks[-1][:-1]
    # Filter any stray '[' or ']'
    return [t for t in toks if t not in ("[", "]")]


# High-confidence subordinate hierarchy tokens that indicate relative display-set output
_KNOWN_SUBORDINATE_TOKENS = {
    "unit",
    "policy",
    "address",
    "address-set",
    "application",
    "application-set",
    "rule",
    "rule-set",
    "security-zone",
    "term",
    "family",
    "then",
    "match",
    "from-zone",
    "to-zone",
}


def validate_input_mode(commands: Sequence[JunosCommand]) -> None:
    """
    Validate that the input represents root-level 'show configuration | display set'
    rather than relative display-set output (e.g. 'set unit 0 ...' from 'edit interfaces ge-0/0/0').
    Conservative: only high-confidence subordinate starting tokens trigger rejection.
    """
    for cmd in commands:
        if cmd.operation in (JunosOperation.SET, JunosOperation.ACTIVATE, JunosOperation.DEACTIVATE):
            if len(cmd.tokens) >= 2:
                first_sub = cmd.tokens[1].lower()
                if first_sub in _KNOWN_SUBORDINATE_TOKENS:
                    raise ValueError(
                        "Juniper SRX parser requires root-level 'show configuration | display set' "
                        f"output; relative display-set input detected starting with '{cmd.tokens[0]} {first_sub}'."
                    )



class JuniperSetTokenizer:
    """Tokenizes JunOS display-set configuration text into sanitized JunosCommand objects."""

    def tokenize(self, content: str) -> List[JunosCommand]:
        commands: List[JunosCommand] = []
        from .syntax import mask_comments

        content = mask_comments(content)

        if _juniper_native is not None and "\x0b" not in content and "\x0c" not in content:
            raw_lines = content.splitlines()
            for line_idx, tokens in _juniper_native.tokenize_display_set(content):
                if tokens is None:
                    stripped = raw_lines[line_idx - 1].strip()
                    try:
                        normalized_line = self._normalize_brackets(stripped)
                        lexer = shlex.shlex(normalized_line, posix=True)
                        lexer.whitespace_split = True
                        lexer.commenters = "#"
                        tokens = list(lexer)
                    except Exception as ex:
                        bad_tokens = stripped.split()
                        sanitized_raw = sanitize_junos_command(bad_tokens)
                        commands.append(
                            JunosCommand(
                                operation=JunosOperation.UNKNOWN,
                                tokens=bad_tokens,
                                raw_sanitized=sanitized_raw,
                                line_number=line_idx,
                                normalized_line_number=line_idx,
                                source_order=line_idx,
                                parse_error=f"Lexical error: {ex}",
                                extraction_status=ExtractionStatus.PARSE_ERROR,
                                requires_manual_review=True,
                            )
                        )
                        continue
                    if not tokens:
                        continue
                commands.append(self.command_from_tokens(tokens, line_idx))
            return commands

        for line_idx, raw_line in enumerate(content.splitlines(), 1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            # Lexical tokenization using shlex
            try:
                # Pre-split brackets if attached to text so [host1 host2] becomes [ host1 host2 ]
                # but preserve brackets in quotes
                normalized_line = self._normalize_brackets(stripped)
                lexer = shlex.shlex(normalized_line, posix=True)
                lexer.whitespace_split = True
                lexer.commenters = "#"
                tokens = list(lexer)
            except Exception as ex:
                # Malformed quoting
                tokens = stripped.split()
                sanitized_raw = sanitize_junos_command(tokens)
                commands.append(
                    JunosCommand(
                        operation=JunosOperation.UNKNOWN,
                        tokens=tokens,
                        raw_sanitized=sanitized_raw,
                        line_number=line_idx,
                        normalized_line_number=line_idx,
                        source_order=line_idx,
                        parse_error=f"Lexical error: {ex}",
                        extraction_status=ExtractionStatus.PARSE_ERROR,
                        requires_manual_review=True,
                    )
                )
                continue

            if not tokens:
                continue

            commands.append(self.command_from_tokens(tokens, line_idx))

        return commands

    @staticmethod
    def command_from_tokens(tokens: List[str], line: int, *, source_order: int | None = None) -> JunosCommand:
        """Build lexical command metadata without serializing and reparsing values."""
        intern = sys.intern
        interned_tokens = [intern(t) if len(t) <= 64 else t for t in tokens]
        operation = {"set": JunosOperation.SET, "activate": JunosOperation.ACTIVATE,
                     "deactivate": JunosOperation.DEACTIVATE}.get(interned_tokens[0].lower(), JunosOperation.UNKNOWN)
        access_denied = has_access_denied_token(interned_tokens)
        command = JunosCommand(
            operation=operation, tokens=interned_tokens, raw_sanitized=sanitize_junos_command(interned_tokens),
            line_number=line, normalized_line_number=source_order or line, source_order=source_order or line,
            access_denied=access_denied, requires_manual_review=access_denied,
        )
        if operation == JunosOperation.UNKNOWN:
            command.parse_error = f"Unrecognized Junos operation: {interned_tokens[0]}"
            command.extraction_status = ExtractionStatus.PARSE_ERROR
            command.requires_manual_review = True
        elif access_denied:
            command.extraction_status = ExtractionStatus.UNSUPPORTED
        return command

    def _normalize_brackets(self, line: str) -> str:
        """Ensure spaces around [ and ] when not inside quoted strings."""
        result: List[str] = []
        in_quote = False
        quote_char = ''
        escaped = False
        for char in line:
            if escaped:
                result.append(char)
                escaped = False
                continue
            if char == '\\' and quote_char != "'":
                result.append(char)
                escaped = True
                continue
            if char in ('"', "'"):
                if not in_quote:
                    in_quote = True
                    quote_char = char
                elif quote_char == char:
                    in_quote = False
                    quote_char = ''
                result.append(char)
            elif in_quote:
                result.append(char)
            elif char == '[':
                result.append(' [ ')
            elif char == ']':
                result.append(' ] ')
            else:
                result.append(char)
        return "".join(result)
