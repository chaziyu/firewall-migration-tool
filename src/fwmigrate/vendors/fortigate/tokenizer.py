import dataclasses
import enum
import re
import shlex
from typing import Iterator


_COMMAND_PART = r'"[^"]*"|[^ \t"]+'
_SIMPLE_QUOTED_COMMAND = re.compile(rf'[ \t]*(?:{_COMMAND_PART})(?:[ \t]+(?:{_COMMAND_PART}))*[ \t]*')
_QUOTED_PARTS = re.compile(_COMMAND_PART)


class TokenType(enum.Enum):
    CONFIG = "config"
    EDIT = "edit"
    SET = "set"
    UNSET = "unset"
    APPEND = "append"
    NEXT = "next"
    END = "end"

    # Recognized but normally not expected in exported configuration.

    STRING = "string"
    COMMENT = "comment"
    UNKNOWN = "unknown"


_TOKEN_TYPES = {token_type.value: token_type for token_type in TokenType}


class TokenizerError(Exception):
    """Raised when FortiGate CLI syntax cannot be tokenized."""


@dataclasses.dataclass(frozen=True, slots=True)
class Token:
    type: TokenType
    value: str
    line_number: int



class FortiGateTokenizer:
    """Tokenize FortiGate CLI syntax without interpreting FortiOS semantics."""

    def __init__(self, text: str):
        self.text = text

    def tokenize(self) -> Iterator[Token]:
        logical_lines: list[str] = []
        start_line_number: int | None = None
        quote: str | None = None
        escaped = False
        Token_ = Token
        COMMENT = TokenType.COMMENT
        STRING = TokenType.STRING
        UNKNOWN = TokenType.UNKNOWN
        get_type = _TOKEN_TYPES.get
        split_simple = self._split_simple_quoted_command

        for line_number, raw_line in enumerate(
            self.text.splitlines(keepends=True),
            start=1,
        ):
            physical_line = raw_line[:-1] if raw_line.endswith("\n") else raw_line
            if physical_line.endswith("\r"):
                physical_line = physical_line[:-1]
            stripped = physical_line.strip()

            if not logical_lines:
                # Ignore empty lines outside a multiline command.
                if not stripped:
                    continue

                # Preserve standalone comments.
                if stripped.startswith("#"):
                    yield Token_(COMMENT, stripped, line_number)
                    continue

                if '"' not in physical_line and "'" not in physical_line and "\\" not in physical_line:
                    parts = physical_line.split()
                    if parts:
                        yield Token_(get_type(parts[0].lower(), UNKNOWN), parts[0], line_number)
                        for part in parts[1:]:
                            yield Token_(STRING, part, line_number)
                    continue

                parts = split_simple(physical_line)
                if parts is not None:
                    if parts:
                        yield Token_(get_type(parts[0].lower(), UNKNOWN), parts[0], line_number)
                        for part in parts[1:]:
                            yield Token_(STRING, part, line_number)
                    continue
                start_line_number = line_number

            # Preserve physical-line contents for multiline quoted values.
            logical_lines.append(physical_line)

            quote, escaped = self._scan_lexical_state(
                physical_line + ("\n" if raw_line.endswith("\n") else ""),
                quote=quote,
                escaped=escaped,
            )
            if quote is not None or escaped:
                continue

            logical_command = "\n".join(logical_lines)

            try:
                parts = self._split_command(logical_command)
            except ValueError as exc:
                raise TokenizerError(
                    f"Malformed syntax at line {start_line_number}: {exc}"
                ) from exc

            assert start_line_number is not None

            if parts:
                yield Token_(get_type(parts[0].lower(), UNKNOWN), parts[0], start_line_number)
                for part in parts[1:]:
                    yield Token_(STRING, part, start_line_number)

            logical_lines.clear()
            start_line_number = None
            quote = None
            escaped = False

        # Unterminated quote / malformed logical command.
        if logical_lines:
            assert start_line_number is not None

            yield Token_(
                UNKNOWN,
                "\n".join(logical_lines),
                start_line_number,
            )

    @staticmethod
    def _split_command(command: str) -> list[str]:
        if '"' not in command and "'" not in command and "\\" not in command:
            return command.split()

        parts = FortiGateTokenizer._split_simple_quoted_command(command)
        if parts is not None:
            return parts

        lexer = shlex.shlex(command, posix=True)

        lexer.whitespace_split = True
        lexer.commenters = ""

        return list(lexer)

    @staticmethod
    def _split_simple_quoted_command(command: str) -> list[str] | None:
        # Only complete whole-token double quotes; complex syntax keeps the scanner.
        if (
            "'" not in command
            and "\\" not in command
            and "\r" not in command
            and "\n" not in command
        ):
            if (
                command.isascii()
                and "\x0b" not in command
                and "\x0c" not in command
                and command.count('"') == 2
            ):
                q1 = command.find('"')
                q2 = command.find('"', q1 + 1)
                if (q1 == 0 or command[q1 - 1] in " \t") and (
                    q2 + 1 == len(command) or command[q2 + 1] in " \t"
                ):
                    parts = command[:q1].split()
                    parts.append(command[q1 + 1:q2])
                    if q2 + 1 < len(command):
                        parts.extend(command[q2 + 1:].split())
                    return parts
            if _SIMPLE_QUOTED_COMMAND.fullmatch(command):
                return [part[1:-1] if part.startswith('"') else part for part in _QUOTED_PARTS.findall(command)]
        return None

    @staticmethod
    def _scan_lexical_state(
        text: str,
        *,
        quote: str | None,
        escaped: bool,
    ) -> tuple[str | None, bool]:
        """Track only quote/escape state across physical lines."""

        for character in text:
            if escaped:
                escaped = False
                continue

            if quote == "'":
                if character == "'":
                    quote = None
                continue

            if character == "\\":
                escaped = True
            elif quote is None and character in ('"', "'"):
                quote = character
            elif quote == '"' and character == '"':
                quote = None

        return quote, escaped

    @staticmethod
    def _tokens_from_parts(
        parts: list[str],
        line_number: int,
    ) -> Iterator[Token]:
        if not parts:
            return

        token_type = _TOKEN_TYPES.get(parts[0].lower(), TokenType.UNKNOWN)

        yield Token(
            token_type,
            parts[0],
            line_number,
        )

        for part in parts[1:]:
            yield Token(
                TokenType.STRING,
                part,
                line_number,
            )
