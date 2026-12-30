"""PAN-OS panorama domain extractors."""

from .scope import extract_panorama_scopes
from .sections import SECTIONS

__all__ = ["SECTIONS", "extract_panorama_scopes"]
