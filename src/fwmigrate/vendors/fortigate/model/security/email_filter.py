from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGEmailFilterProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    feature_set: str | None = None
    replacemsg_group: str | None = None
    spam_filtering: str | None = None
    options: list[str] = Field(default_factory=list)
    spam_log: str | None = None
    spam_log_fortiguard_response: str | None = None
    external: str | None = None
    spam_bword_table: int | None = None
    spam_bword_threshold: int | None = None
    spam_bwl_table: int | None = None
    spam_mheader_table: int | None = None
    spam_ipbwl_table: int | None = None
    spam_iptrust_table: int | None = None
