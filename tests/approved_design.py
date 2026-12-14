"""Build API fixtures through the same signed review flow as the frontend."""

from tests.support.web import TARGET, approved_migrate, approved_payload

__all__ = ["TARGET", "approved_migrate", "approved_payload"]
