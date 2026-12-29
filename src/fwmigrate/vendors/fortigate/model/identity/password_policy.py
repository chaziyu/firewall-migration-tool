from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGPasswordPolicy(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    expire_status: str | None = None
    expire_days: int | None = None
    warn_days: str | None = None
    min_lower_case_letter: int | None = None
    min_upper_case_letter: int | None = None
    min_non_alphanumeric: int | None = None
    min_number: int | None = None
    minimum_length: int | None = None
    min_change_characters: int | None = None
    change_4_characters: str | None = None
    reuse_password: str | None = None


class FGSystemPasswordPolicy(FGScopedSourceModel):
    vdom: str | None = "root"
    status: str | None = None
    apply_to: list[str] = Field(default_factory=list)
    minimum_length: int | None = None
    min_lower_case_letter: int | None = None
    min_upper_case_letter: int | None = None
    min_non_alphanumeric: int | None = None
    min_number: int | None = None
    min_change_characters: int | None = None
    expire_status: str | None = None
    expire_day: int | None = None
    reuse_password: str | None = None
