"""TSF overview assembled from existing health evidence and file metadata."""

from fwmigrate.tsf.source_catalog import build_source_catalog


def evaluate_tsf_overview(index, *, inspect=False):
    """Return metadata immediately. Health is loaded independently through its existing API."""
    from fwmigrate.tsf.source_capture import inspect_captures

    captures = inspect_captures(index) if inspect else getattr(index, "_tsf_source_captures", None)
    return {"success": True, "catalog": build_source_catalog(index, capture_info=captures)}
