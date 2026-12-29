from typing import Any

from .base import FGScopedSourceModel
from pydantic import BaseModel, Field


class FGSessionHelper(FGScopedSourceModel):
    id: int | None = None
    name: str | None = None
    port: int | None = None
    protocol: int | None = None
    vdom: str | None = "root"
