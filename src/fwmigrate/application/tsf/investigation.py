"""Application boundary for TSF incident investigations."""

from fwmigrate.application.errors import ValidationError
from fwmigrate.tsf.timeline import build_incident_timeline
from fwmigrate.tsf.scenarios import investigate_scenario


def investigate_incident(index, *, categories=None, start="", end="", continuation=None, source=None):
    try:
        return build_incident_timeline(index, categories=categories, start=start, end=end,
                                       continuation=continuation, source=source)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc


def investigate_log_scenario(index, *, kind, filters=None, start="", end="", continuation=None, source=None):
    try:
        return investigate_scenario(index, kind=kind, filters=filters, start=start, end=end,
                                    continuation=continuation, source=source)
    except ValueError as exc:
        raise ValidationError(str(exc)) from exc
