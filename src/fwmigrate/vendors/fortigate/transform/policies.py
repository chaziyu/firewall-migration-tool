"""FortiOS firewall-policy semantics for report views."""
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class PolicyFieldSemantic:
    source_value: str | None
    effective_value: str | None
    origin: str
    status: str
    reference: str | None = None


@dataclass(frozen=True, slots=True)
class PolicySemanticView:
    action: PolicyFieldSemantic
    status: PolicyFieldSemantic
    state: str
    address_family: str


def _policy_field(policy, field: str, effective_values=()) -> PolicyFieldSemantic:
    value = getattr(policy, field, None)
    explicit = {str(key).replace("-", "_") for key in (policy.explicit_fields or set())}
    unset = {str(key).replace("-", "_") for key in (policy.unset_fields or set())}
    raw = {str(key).replace("-", "_") for key in (policy.raw_extra or {})}
    if any(key == field or key.endswith("_" + field) for key in raw):
        return PolicyFieldSemantic(value, None, "Malformed source", "UNSUPPORTED")
    if any(key == field or key.endswith("_" + field) for key in unset):
        return PolicyFieldSemantic(value, None, "Explicitly unset", "UNRESOLVED")
    if any(key == field or key.endswith("_" + field) for key in explicit):
        return PolicyFieldSemantic(value, value, "Explicit", "RESOLVED" if value is not None else "UNRESOLVED")
    if value is not None:
        return PolicyFieldSemantic(value, value, "Present without explicit provenance", "RESOLVED")
    owner = policy.vdom or "root"
    name = str(policy.policy_id)
    matches = [item for item in effective_values if item.vdom == owner and item.kind == "policy"
               and item.name == name and item.field == field]
    if len(matches) == 1:
        item = matches[0]
        return PolicyFieldSemantic(value, str(item.value), "FortiOS documented default", "RESOLVED", item.reference)
    if len(matches) > 1:
        return PolicyFieldSemantic(value, None, "Ambiguous default evidence", "AMBIGUOUS")
    return PolicyFieldSemantic(value, None, "Not established", "UNRESOLVED")


def policy_semantics(policy, effective_values=()) -> PolicySemanticView:
    """Expose source action/state separately from conservative display fallbacks."""
    action = _policy_field(policy, "action", effective_values)
    status = _policy_field(policy, "status", effective_values)
    effective_action = action.effective_value or (policy.action or "deny")
    effective_status = status.effective_value or policy.status or "enable"
    state = ("DISABLED" if status.status == "RESOLVED" and effective_status.lower() == "disable" else
             "ACTIVE" if status.status == "RESOLVED" and effective_status.lower() == "enable" else "UNRESOLVED")
    has_v4 = bool(policy.srcaddr or policy.dstaddr)
    has_v6 = bool(policy.srcaddr6 or policy.dstaddr6)
    family = "mixed" if has_v4 and has_v6 else "ipv6" if has_v6 else "ipv4" if has_v4 else "unresolved"
    return PolicySemanticView(
        action=PolicyFieldSemantic(action.source_value, effective_action, action.origin, action.status, action.reference),
        status=PolicyFieldSemantic(status.source_value, effective_status, status.origin, status.status, status.reference),
        state=state,
        address_family=family,
    )


def effective_policy_action(action: str | None) -> str:
    """Use the FortiOS deny default when the source action is absent or empty.

    The selected FortiGate CLI reference documents deny for firewall policy.
    Explicit source values are preserved without mutating the source model.
    """
    return action or "deny"
