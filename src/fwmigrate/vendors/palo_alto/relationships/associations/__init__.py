"""PAN-OS interface address and management profile association helpers."""

from __future__ import annotations

from .addresses import address_interface_associations
from .management import InterfaceManagementAccess

__all__ = ["InterfaceManagementAccess", "address_interface_associations"]
