from __future__ import annotations

from ...model.config import FortiGateConfig
from ...derived import DerivedViews
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationSeverity
from ...relationships.references import BrokenReference, DuplicateObject



def validate_references(config: FortiGateConfig, derived: DerivedViews):
    for duplicate in derived.references.iter_duplicates():
        yield _duplicate_object_issue(
                duplicate
            )

    for administrator in config.system.administrators:
        if not administrator.remote_group:
            continue
        scope = administrator.cli_vdom if administrator.cli_vdom is not None else "global"
        resolution = derived.administrator_remote_groups.get((scope, administrator.name))
        if resolution is not None and resolution.status == "missing":
            yield ValidationFinding(FindingCode.ADMIN_GROUP_MISSING,
                severity=ValidationSeverity.WARNING,
                domain="administrator",
                vdom=scope,
                object_name=administrator.name,
                field="remote_group",
                message=(
                    f"Missing from source: administrator {administrator.name!r} references "
                    f"remote user group {administrator.remote_group!r}. The backup may be incomplete."
                ), evidence=ValidationEvidence(source_scope=administrator.source_scope, native_field='remote-group', resolution=resolution.status))

    # --------------------------------------------------------------
    # Broken references
    # --------------------------------------------------------------

    for broken in derived.broken_references:
        yield _broken_reference_issue(
                broken
            )


def _duplicate_object_issue(
    duplicate: DuplicateObject,
) -> ValidationFinding:
    return ValidationFinding(FindingCode.REF_DUPLICATE,
        severity=ValidationSeverity.ERROR,
        domain=duplicate.kind.value,
        vdom=duplicate.vdom,
        object_name=duplicate.name,
        field="name",
        message=(
            "Multiple explicit objects with this name were extracted in "
            "the same VDOM and object type; source identity is ambiguous."
        ), evidence=ValidationEvidence(native_field='name'))


def _broken_reference_issue(
    broken: BrokenReference,
) -> ValidationFinding:
    expected = ", ".join(
        kind.value
        for kind in broken.expected_kinds
    )

    if broken.resolution_status != "Missing":
        return ValidationFinding(FindingCode.REF_AMBIGUOUS if broken.resolution_status == 'Ambiguous' else FindingCode.REF_UNVERIFIED,
            severity=ValidationSeverity.WARNING,
            domain=broken.source_kind,
            vdom=broken.source_vdom,
            object_name=broken.source_name,
            field=broken.source_field,
            message=f"Reference {broken.reference!r}: {broken.resolution_status}. Expected: {expected}.", evidence=ValidationEvidence(
            source_identity=broken.source_identity,
            source_scope=broken.source_identity.scope if broken.source_identity else None,
            source_occurrence=broken.source_occurrence,
            native_field=broken.source_field, resolution=broken.resolution_status,
        ))

    return ValidationFinding(FindingCode.REF_MISSING,
        severity=ValidationSeverity.ERROR,
        domain=broken.source_kind,
        vdom=broken.source_vdom,
        object_name=broken.source_name,
        field=broken.source_field,
        message=(
            f"Reference {broken.reference!r} "
            "could not be resolved in the same "
            f"VDOM. Expected: {expected}."
        ), evidence=ValidationEvidence(
        source_identity=broken.source_identity,
        source_scope=broken.source_identity.scope if broken.source_identity else None,
        source_occurrence=broken.source_occurrence,
        native_field=broken.source_field, resolution=broken.resolution_status,
    ))
