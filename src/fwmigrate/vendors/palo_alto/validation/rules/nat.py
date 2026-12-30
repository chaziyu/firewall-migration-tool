"""NAT rule validation rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..common.constraints import validate_ports
from ..common.identity import check_duplicate_names
from ..context import PANValidationContext


def validate_nat(context: PANValidationContext, collector: PANValidationCollector) -> None:
    rules = context.config.nat.rules
    check_duplicate_names(collector, "nat", rules)

    for rule in rules:
        for translation in (rule.destination_translation, rule.dynamic_destination_translation):
            port = getattr(translation, "translated_port", None) if translation else None
            if port and not validate_ports(port, minimum=1):
                collector.add(
                    "error",
                    "nat",
                    f"malformed translated port: {port!r}",
                    rule,
                    "translated_port",
                    code="PAN_INVALID_PORT_RANGE",
                    evidence=port,
                )
        unknown_source_translation = bool(rule.raw_extra.get("source-translation"))
        if unknown_source_translation:
            collector.add(
                "warning",
                "nat",
                "NAT rule contains unsupported source-translation source configuration",
                rule,
                "translation",
                code="PAN_NAT_TRANSLATION_UNSUPPORTED",
            )
        if (
            rule.disabled in {"yes", "true"}
            and not rule.source_translation
            and not rule.destination_translation
            and not rule.dynamic_destination_translation
        ):
            continue
        if (
            rule.source_translation is None
            and rule.destination_translation is None
            and rule.dynamic_destination_translation is None
            and not unknown_source_translation
        ):
            collector.add(
                "warning",
                "nat",
                "NAT rule has no explicit translation branch",
                rule,
                "translation",
                code="PAN_NAT_TRANSLATION_MISSING",
            )


__all__ = ["validate_nat"]
