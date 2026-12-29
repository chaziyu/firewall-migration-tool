
from .base import FGScopedSourceModel


class FGSessionHelper(FGScopedSourceModel):
    id: int | None = None
    name: str | None = None
    port: int | None = None
    protocol: int | None = None
    vdom: str | None = "root"
