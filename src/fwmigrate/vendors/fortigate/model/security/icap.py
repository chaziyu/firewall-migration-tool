from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGICAPHeader(FGScopedSourceModel):
    id: int | None = None
    name: str | None = None
    content: str | None = None
    base64_encoding: str | None = None


class FGICAPProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    request: str | None = None
    response: str | None = None
    request_server: str | None = None
    response_server: str | None = None
    request_path: str | None = None
    response_path: str | None = None
    request_failure: str | None = None
    response_failure: str | None = None
    respmod_default_action: str | None = None
    streaming_content_bypass: str | None = None
    file_transfer: list[str] = Field(default_factory=list)
    file_transfer_server: str | None = None
    file_transfer_path: str | None = None
    methods: list[str] = Field(default_factory=list)
    timeout: int | None = None
    preview: str | None = None
    preview_data_length: int | None = None
    headers: list[FGICAPHeader] = Field(default_factory=list)
