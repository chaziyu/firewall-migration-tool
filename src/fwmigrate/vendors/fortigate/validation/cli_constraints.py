"""Read-only checks against the selected FortiOS 7.4.6 CLI reference."""
from fwmigrate.vendors.fortigate.transform.address_families import ipv4_ip_pools
from ..model.config import FortiGateConfig
from .models import FindingCode, ValidationEvidence, ValidationFinding, ValidationIssue, ValidationSeverity, make_finding


def validate_cli_findings(config: FortiGateConfig, *, source_version: str | None = None) -> list[ValidationFinding]:
    # These bounds are documented for the exact reviewed release only.
    if source_version != '7.4.6':
        return []
    issues = []
    # Bounds are version-specific; no defaults are supplied for absent fields.
    for objects, domain, constraints in (
        (ipv4_ip_pools(config), "ip_pool", (("startport", 5117, 65533), ("endport", 5117, 65533))),
        (config.objects.one_time_schedules, "schedule_onetime", (("expiration_days", 0, 100),)),
    ):
        for item in objects:
            for field, minimum, maximum in constraints:
                value = getattr(item, field)
                if field in item.explicit_fields and value is not None and not minimum <= value <= maximum:
                    issues.append(make_finding(FindingCode.CLI_BOUND, ValidationIssue(
                        severity=ValidationSeverity.WARNING, domain=domain,
                        vdom=item.vdom, object_name=item.name, field=field,
                        message=f"FortiOS 7.4.6: {field.replace('_', '-')} must be {minimum}â€“{maximum}; explicit value is {value}.",
                    ), evidence=ValidationEvidence(native_field=field.replace('_', '-'), documentation='FortiOS 7.4.6 CLI reference', version='7.4.6')))

    allowed_days = {"sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "none"}
    for item in config.objects.recurring_schedules:
        invalid = [day for day in item.days if day not in allowed_days]
        if "days" in item.explicit_fields and invalid:
            issues.append(make_finding(FindingCode.CLI_DAY, ValidationIssue(
                severity=ValidationSeverity.WARNING, domain="schedule_recurring",
                vdom=item.vdom, object_name=item.name, field="day",
                message=f"FortiOS 7.4.6: invalid recurring schedule day values: {', '.join(invalid)}.",
            ), evidence=ValidationEvidence(native_field='day', documentation='FortiOS 7.4.6 CLI reference', version='7.4.6')))
    return issues


def validate_cli_constraints(config: FortiGateConfig) -> list[ValidationIssue]:
    return [finding.issue for finding in validate_cli_findings(config)]
