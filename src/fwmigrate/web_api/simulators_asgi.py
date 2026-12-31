"""FastAPI router for Domain 4: policy/route lookup, packet trace, and config diff."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from fwmigrate.application.simulator_contracts import (
    SUPPORTED_DIFF_VENDORS,
    SUPPORTED_POLICY_VENDORS,
    SUPPORTED_ROUTE_VENDORS,
)
from fwmigrate.web_api.source_asgi import _analyze
from fwmigrate.web_asgi import dependencies_from
from fwmigrate.web_support.asgi_transport import mounted_file_from, read_mounted_file

router = APIRouter()


class SimulatorRequest(BaseModel):
    model_config = ConfigDict(extra="allow")
    source_vendor: str = ""
    source: dict[str, Any] | None = None
    source_digest: str | None = None
    source_name: str | None = None
    evidence_id: str | None = None


def _run_sim(request: Request, data: SimulatorRequest, supported: frozenset[str], method: str):
    payload = data.model_dump()
    vendor = str(payload.get("source_vendor") or "").strip().lower()
    if vendor not in supported:
        raise ValueError(f"This diagnostic supports {', '.join(sorted(supported))} only")
    entry, deps = _analyze(request, payload, vendor, use_cache=True)
    from fwmigrate.application.simulators import SimulatorsService

    return getattr(SimulatorsService(deps), method)(entry, payload)


@router.post("/api/source/policy-lookup")
async def source_policy_lookup(request: Request, data: SimulatorRequest):
    return _run_sim(request, data, SUPPORTED_POLICY_VENDORS, "policy_lookup")


@router.post("/api/source/route-lookup")
async def source_route_lookup(request: Request, data: SimulatorRequest):
    return _run_sim(request, data, SUPPORTED_ROUTE_VENDORS, "route_lookup")


@router.post("/api/source/packet-trace")
async def source_packet_trace(request: Request, data: SimulatorRequest):
    return _run_sim(request, data, SUPPORTED_POLICY_VENDORS, "packet_trace")


@router.post("/api/source/config-diff")
async def source_config_diff(request: Request, data: SimulatorRequest | None = None):
    mount = mounted_file_from(request)
    if mount is not None:
        path, form = mount
        payload: dict[str, Any] = {
            "source_vendor": form.get("source_vendor", ""),
            "source": form.get("source") or None,
            "source_digest": form.get("source_digest") or None,
            "source_name": form.get("source_name") or None,
        }
        compare_bytes = read_mounted_file(path, max_bytes=int(dependencies_from(request).max_source_bytes))
        compare_name = str(form.get("filename") or "compare.conf")
        compare_src = None
    else:
        if data is None:
            raise ValueError("Config diff request must be multipart form data or JSON")
        payload = data.model_dump()
        compare_bytes = None
        compare_name = None
        compare_src = payload.get("compare_source")

    vendor = str(payload.get("source_vendor") or "").strip().lower()
    if vendor not in SUPPORTED_DIFF_VENDORS:
        raise ValueError("Config diff supports fortigate, palo_alto, cisco_asa, and juniper_srx only")
    before_entry, deps = _analyze(request, payload, vendor, use_cache=True)
    from fwmigrate.application.simulators import SimulatorsService

    svc = SimulatorsService(deps)
    if compare_bytes is not None:
        after_analysis, after_name = svc.analyze_comparison_source(vendor, raw_bytes=compare_bytes, filename=compare_name)
    else:
        after_analysis, after_name = svc.analyze_comparison_source(vendor, compare_source=compare_src)
    return svc.config_diff(before_entry, after_analysis, after_name=after_name)
