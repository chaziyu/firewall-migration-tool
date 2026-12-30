"""PAN-OS security assessment rules package."""

from __future__ import annotations

from .runner import AUDIT_RULES, run_security_audit

__all__ = ["AUDIT_RULES", "run_security_audit"]
