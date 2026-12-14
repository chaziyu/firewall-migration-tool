"""Transport-independent migration review state and target-evidence coordination."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.migration.design import clone_analysis, require_complete_collection


@lru_cache(maxsize=1)
def _fg_pa_app() -> Any:
    import fwmigrate.conversion.fortigate_to_palo_alto.application as mod

    return mod


@lru_cache(maxsize=1)
def _pa_fingerprint() -> Any:
    import fwmigrate.vendors.palo_alto.config_fingerprint as mod

    return mod


@dataclass(frozen=True)
class TargetEvidenceContext:
    """Validated target PAN-OS evidence bound to a FortiGate-to-PAN-OS review."""

    analysis: Any
    source_digest: str
    devices: tuple[str, ...]
    selected_device: str | None
    baseline_sha256: str

    @property
    def metadata(self) -> dict[str, Any]:
        app_mod = _fg_pa_app()
        fp_mod = _pa_fingerprint()
        return {
            "vendor": "palo_alto",
            "config_digest": self.source_digest,
            "device": self.selected_device,
            "serial": app_mod.target_serial(self.analysis, self.selected_device),
            "baseline_sha256": self.baseline_sha256,
            "baseline_format": fp_mod.BASELINE_FORMAT,
        }


class MigrationReviewService:
    """Coordinates review state construction without HTTP/Flask dependencies."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def build_target_context(
        self,
        target_entry: AnalysisResult | None,
        *,
        workflow_mode: str | None = None,
        target_device: str | None = None,
        source_text: str | None = None,
    ) -> TargetEvidenceContext | None:
        app_mod = _fg_pa_app()
        if app_mod.draft_context("", workflow_mode=workflow_mode)["workflow_mode"] == "OFFLINE_EXPORT":
            return None
        if target_entry is None:
            return None
        analysis = clone_analysis(target_entry)
        devices = app_mod.target_devices(analysis)
        selected = target_device or (devices[0] if len(devices) == 1 else None)
        if selected and selected not in devices:
            raise ValidationError("Selected target device is not in the uploaded PAN-OS configuration")
        if source_text is None:
            source_text = (target_entry.evidence or {}).get("source_text", "")
        return TargetEvidenceContext(
            analysis,
            target_entry.source_digest,
            tuple(devices),
            selected,
            _pa_fingerprint().destination_fingerprint(source_text),
        )

    def build_fortigate_to_palo_alto_review(
        self,
        entry: AnalysisResult,
        *,
        previous_document: dict[str, Any] | None = None,
        target_context: TargetEvidenceContext | None = None,
        reference_role: str | None = None,
        apply_deterministic: bool = False,
        include_configuration: bool = False,
    ) -> dict[str, Any]:
        require_complete_collection(entry)
        analysis = clone_analysis(entry)
        target_metadata = target_context.metadata if target_context else None
        use_target = target_context is not None and reference_role != "TEMPLATE"
        state = _fg_pa_app().build_review_state(
            analysis.extracted.config,
            analysis.derived,
            entry.source_digest,
            previous_document=previous_document,
            target=target_context.analysis if use_target else None,
            target_device=target_context.selected_device if use_target else None,
            target_metadata=target_metadata if use_target else None,
            target_device_count=len(target_context.devices) if target_context else 0,
            apply_deterministic=apply_deterministic,
            include_configuration=include_configuration,
        )
        return {"analysis": analysis, "target_context": target_context, **state}
