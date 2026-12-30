"""Identity and authentication profile validation rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..common.identity import check_duplicate_names
from ..context import PANValidationContext


def validate_identity(context: PANValidationContext, collector: PANValidationCollector) -> None:
    ident = context.config.identity
    for family, items in (
        ("local-user", ident.local_users),
        ("local-user-group", ident.local_user_groups),
        ("group-mapping", ident.group_mappings),
        ("dynamic-user-group", ident.dynamic_user_groups),
        ("authentication-profile", ident.authentication_profiles),
        ("authentication-sequence", ident.authentication_sequences),
    ):
        check_duplicate_names(collector, family, items)


__all__ = ["validate_identity"]
