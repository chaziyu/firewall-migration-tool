from __future__ import annotations

from .nodes import (
    CommandNode,
    CommentNode,
    ConfigNode,
    EditNode,
    FortiGateConfigTree,
    UnknownCommandNode,
)

from .tokenizer import (
    FortiGateTokenizer,
    TokenizerError,
    Token,
    TokenType,
)
from fwmigrate.native_runtime import load_extension

_fortigate_native = load_extension(
    "fwmigrate.vendors.fortigate._fortigate_native", feature="fortigate_extraction"
)

_CONFIG = TokenType.CONFIG
_EDIT = TokenType.EDIT
_SET = TokenType.SET
_UNSET = TokenType.UNSET
_APPEND = TokenType.APPEND
_NEXT = TokenType.NEXT
_END = TokenType.END
_STRING = TokenType.STRING
_COMMENT = TokenType.COMMENT
_UNKNOWN = TokenType.UNKNOWN


class ParserError(Exception):
    """Raised when FortiGate CLI structure is malformed."""


class FortiGateParser:
    """
    Parse FortiGate CLI tokens into a structural source tree.

    Responsibilities:
        - config / edit hierarchy
        - set / unset / append commands
        - comments
        - source line information

    Non-responsibilities:
        - FortiOS defaults
        - semantic normalization
        - typed FortiGate model construction
        - reference resolution
        - validation
        - secret interpretation
    """

    def __init__(self, tokenizer: FortiGateTokenizer):
        self._tokens: list[Token] = list(tokenizer.tokenize())
        self._index: int = 0
        self._length: int = len(self._tokens)

    def parse(self) -> FortiGateConfigTree:
        tree = FortiGateConfigTree()

        while (token := self.peek()) is not None:
            token_type = token.type
            if token_type is _COMMENT:
                comment = self.consume(_COMMENT)

                tree.comments.append(
                    CommentNode(
                        value=comment.value,
                        line_number=comment.line_number,
                    )
                )
                continue

            if token_type is _CONFIG:
                tree.configs.append(self.parse_config())
                continue

            if token_type is _UNKNOWN:
                tree.unknown_commands.append(
                    self.parse_unknown_command()
                )
                continue

            raise ParserError(
                f"Unexpected token {token_type.value!r} "
                f"at line {token.line_number}: {token.value!r}"
            )

        return tree

    # ------------------------------------------------------------------
    # Config hierarchy
    # ------------------------------------------------------------------

    def parse_config(self) -> ConfigNode:
        config_token = self.consume(_CONFIG)

        name = self.read_line_values(
            line_number=config_token.line_number
        )

        if not name:
            raise ParserError(
                f"Missing section name after 'config' "
                f"at line {config_token.line_number}"
            )

        node = ConfigNode(
            name=" ".join(name),
            start_line_number=config_token.line_number,
        )

        while (token := self.peek()) is not None:
            token_type = token.type
            if token_type is _END:
                node.end_line_number = self.consume(
                    _END
                ).line_number
                return node

            if token_type is _EDIT:
                node.edits.append(self.parse_edit(section_name=node.name))
                continue

            if token_type is _CONFIG:
                node.children.append(self.parse_config())
                continue

            if token_type is _SET or token_type is _UNSET or token_type is _APPEND:
                node.commands.append(self.parse_command())
                continue

            if token_type is _COMMENT:
                comment = self.consume(_COMMENT)

                node.comments.append(
                    CommentNode(
                        value=comment.value,
                        line_number=comment.line_number,
                    )
                )
                continue

            if token_type is _UNKNOWN:
                node.commands.append(self.parse_unknown_command())
                continue

            raise ParserError(
                f"Unexpected token inside config {node.name!r}: "
                f"{token_type.value!r} at line {token.line_number}"
            )

        raise ParserError(
            f"Unterminated config {node.name!r} "
            f"starting at line {node.start_line_number}"
        )

    def parse_edit(self, *, section_name: str) -> EditNode:
        edit_token = self.consume(_EDIT)

        values = self.read_line_values(
            line_number=edit_token.line_number
        )

        if not values:
            raise ParserError(
                f"Missing identifier after 'edit' "
                f"at line {edit_token.line_number}"
            )

        # FortiGate edit identifiers are normally a single shlex value,
        # but joining keeps malformed/unusual input recoverable.
        name = " ".join(values)

        node = EditNode(
            name=name,
            start_line_number=edit_token.line_number,
        )

        while (token := self.peek()) is not None:
            token_type = token.type
            if token_type is _NEXT:
                node.end_line_number = self.consume(
                    _NEXT
                ).line_number
                return node

            if token_type is _END and section_name == "vdom":
                node.end_line_number = token.line_number
                return node

            if token_type is _CONFIG:
                node.children.append(self.parse_config())
                continue

            if token_type is _SET or token_type is _UNSET or token_type is _APPEND:
                node.commands.append(self.parse_command())
                continue

            if token_type is _COMMENT:
                comment = self.consume(_COMMENT)

                node.comments.append(
                    CommentNode(
                        value=comment.value,
                        line_number=comment.line_number,
                    )
                )
                continue

            if token_type is _EDIT:
                raise ParserError(
                    f"Nested 'edit' without closing previous edit "
                    f"at line {token.line_number}"
                )

            if token_type is _END:
                raise ParserError(
                    f"Expected 'next' before 'end' for edit "
                    f"{node.name!r} started at "
                    f"line {node.start_line_number}"
                )

            if token_type is _UNKNOWN:
                node.commands.append(self.parse_unknown_command())
                continue

            raise ParserError(
                f"Unexpected token inside edit {node.name!r}: "
                f"{token_type.value!r} at line {token.line_number}"
            )

        raise ParserError(
            f"Unterminated edit {node.name!r} "
            f"starting at line {node.start_line_number}"
        )

    # ------------------------------------------------------------------
    # Commands
    # ------------------------------------------------------------------

    def parse_command(self) -> CommandNode:
        token = self.next_token()

        if token is None:
            raise ParserError("Unexpected end of token stream")

        token_type = token.type
        if token_type is not _SET and token_type is not _UNSET and token_type is not _APPEND:
            raise ParserError(
                f"Expected command token, got {token_type.value!r}"
            )

        values = self.read_line_values(
            line_number=token.line_number
        )

        if not values:
            raise ParserError(
                f"Missing key after {token.value!r} "
                f"at line {token.line_number}"
            )

        key = values[0]
        command_values = values[1:]

        return CommandNode(
            operation=token_type.value,
            key=key,
            values=command_values,
            line_number=token.line_number,
        )

    def parse_unknown_command(self) -> UnknownCommandNode:
        token = self.consume(_UNKNOWN)

        values = self.read_line_values(
            line_number=token.line_number
        )

        return UnknownCommandNode(
            keyword=token.value,
            values=values,
            line_number=token.line_number,
        )

    # ------------------------------------------------------------------
    # Token helpers
    # ------------------------------------------------------------------

    def peek(self) -> Token | None:
        if self._index < self._length:
            return self._tokens[self._index]
        return None

    def next_token(self) -> Token | None:
        idx = self._index
        if idx < self._length:
            self._index = idx + 1
            return self._tokens[idx]
        return None

    def consume(self, expected: TokenType) -> Token:
        token = self.next_token()

        if token is None:
            raise ParserError(
                f"Expected {expected.value!r}, "
                "but reached end of input"
            )

        if token.type is not expected:
            raise ParserError(
                f"Expected {expected.value!r} at "
                f"line {token.line_number}, "
                f"got {token.type.value!r} ({token.value!r})"
            )

        return token

    def read_line_values(
        self,
        *,
        line_number: int,
    ) -> list[str]:
        values: list[str] = []
        tokens = self._tokens
        idx = self._index
        length = self._length

        while idx < length:
            token = tokens[idx]
            if token.type is not _STRING or token.line_number != line_number:
                break
            values.append(token.value)
            idx += 1

        self._index = idx
        return values


def parse_fortigate_config(
    text: str,
    *,
    compact: bool = False,
) -> FortiGateConfigTree:
    if _fortigate_native is not None and "\x0b" not in text and "\x0c" not in text:
        if compact and hasattr(_fortigate_native, "parse_fortigate_compact"):
            from .compact_ast import CompactFortiGateTree

            capsule = _fortigate_native.parse_fortigate_compact(
                text,
                TokenizerError,
                ParserError,
            )
            return CompactFortiGateTree(_fortigate_native, capsule)  # type: ignore[return-value]
        return _fortigate_native.parse_fortigate_config(
            text,
            FortiGateConfigTree,
            ConfigNode,
            EditNode,
            CommandNode,
            UnknownCommandNode,
            CommentNode,
            TokenizerError,
            ParserError,
        )

    tokenizer = FortiGateTokenizer(text)
    parser = FortiGateParser(tokenizer)

    return parser.parse()
