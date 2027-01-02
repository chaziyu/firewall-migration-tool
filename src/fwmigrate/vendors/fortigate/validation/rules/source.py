from __future__ import annotations

from ...extraction.result import ExtractionResult
from ..models import FindingCode, ValidationEvidence, ValidationFinding, ValidationSeverity



def validate_source_identity(extracted: ExtractionResult):
    typed_inventory = extracted.typed_inventory
    identity_index = extracted.identity_index
    for identity, candidates in identity_index.items():
        if len(candidates) > 1:
            yield ValidationFinding(FindingCode.SOURCE_IDENTITY,
                severity=ValidationSeverity.WARNING, domain="source_identity",
                vdom=identity.scope.vdom, object_name=identity.object_name,
                field=identity.source_path,
                message="Multiple typed objects share this source identity; coverage is unverified.", evidence=ValidationEvidence(source_identity=identity, source_scope=identity.scope))
    for source_path, objects in typed_inventory.items():
        for position, item in enumerate(objects):
            for key in getattr(item.model, "raw_extra", {}):
                if key.startswith("unparsed_"):
                    yield ValidationFinding(FindingCode.SOURCE_MALFORMED,
                        severity=ValidationSeverity.WARNING, domain="source_value",
                        vdom=item.identity.scope.vdom,
                        object_name=item.identity.object_name, field=key.removeprefix("unparsed_"),
                        message=f"Malformed primitive source value in {source_path}; complete evidence is retained in Source Inventory and raw_extra.", evidence=ValidationEvidence(source_identity=item.identity, source_scope=item.identity.scope, source_occurrence=position))
