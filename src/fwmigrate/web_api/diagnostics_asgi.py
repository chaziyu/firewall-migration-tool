"""FastAPI router for Domain 4: overview, security audit, PM Lookup, and SSL-to-IPSec."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.diagnostics_contracts import (
    SUPPORTED_DIAGNOSTIC_VENDORS,
    SUPPORTED_STATIC_AUDIT_VENDORS,
)
from fwmigrate.web_api.source_asgi import _analyze
from fwmigrate.web_support.asgi_transport import (
    acquire_export_permit,
    error_json,
    stream_artifact_response,
)

router = APIRouter()


class DiagnosticRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    source_vendor: str = ""
    source: dict[str, Any] | None = None
    source_digest: str | None = None
    source_name: str | None = None
    evidence_id: str | None = None


def _diagnostics_service(request: Request):
    from fwmigrate.application.diagnostics import DiagnosticsService

    host_app = request.app.state.host_app
    svc = host_app.extensions.get("diagnostics_service")
    if svc is None:
        svc = DiagnosticsService(analysis_cache=host_app.extensions.get("analysis_cache"))
        host_app.extensions["diagnostics_service"] = svc
    return svc


def _parse_entry(request: Request, data: DiagnosticRequest, *, static: bool = False):
    payload = data.model_dump()
    vendor = str(payload.get("source_vendor") or "").strip().lower()
    supported = SUPPORTED_STATIC_AUDIT_VENDORS if static else SUPPORTED_DIAGNOSTIC_VENDORS
    if vendor not in supported:
        msg = (
            "Static security assessment is unsupported for this vendor"
            if static
            else "Security diagnostics support fortigate, palo_alto, cisco_asa, and juniper_srx only"
        )
        raise ValueError(msg)
    entry, _ = _analyze(request, payload, vendor, use_cache=True)
    return entry, payload


@router.post("/api/source/overview")
async def source_overview(request: Request, data: DiagnosticRequest):
    entry, _ = _parse_entry(request, data, static=True)
    return _diagnostics_service(request).run_overview(entry)


@router.post("/api/source/audit")
async def source_security_audit(request: Request, data: DiagnosticRequest):
    entry, _ = _parse_entry(request, data, static=True)
    return _diagnostics_service(request).run_security_audit(entry)


@router.post("/api/source/exposure-probe")
async def source_exposure_probe(request: Request):
    # Static Web never enables live exposure probing.
    if request.app.state.config.get("BROWSER_RUNTIME", False):
        return error_json(403, "Live exposure probing is disabled on this server.")
    return error_json(403, "Live exposure probing requires the local/desktop runtime.")


@router.post("/api/source/pm-lookup")
async def source_pm_lookup(request: Request, data: DiagnosticRequest):
    entry, _ = _parse_entry(request, data)
    return {"success": True, **_diagnostics_service(request).evaluate_pm_lookup(entry)}


@router.post("/api/source/pm-lookup/export")
async def source_pm_lookup_export(request: Request, data: DiagnosticRequest):
    release_export, busy = acquire_export_permit(request)
    if busy is not None:
        return busy
    try:
        entry, _ = _parse_entry(request, data)
        artifact = _diagnostics_service(request).export_pm_lookup_excel(entry)
        return stream_artifact_response(request, artifact, on_close=release_export)
    except BaseException:
        release_export()
        raise


@router.post("/api/source/ssl-to-ipsec")
async def source_ssl_to_ipsec(request: Request, data: DiagnosticRequest):
    payload = data.model_dump()
    if str(payload.get("source_vendor") or "").strip().lower() != "fortigate":
        raise ValueError("SSL-VPN to IPSec assistant supports fortigate only")
    entry, _ = _analyze(request, payload, "fortigate", use_cache=True)
    vdom = str(payload.get("vdom") or "").strip() or None
    return _diagnostics_service(request).run_ssl_to_ipsec(entry, vdom=vdom, overrides=payload.get("overrides"))
