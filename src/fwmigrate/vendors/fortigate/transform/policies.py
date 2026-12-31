"""Evidence-backed FortiGate firewall policy semantics."""

from dataclasses import dataclass
from copy import deepcopy

from ..relationships.references.models import ResolutionStatus
from .contracts import EvidenceOrigin, SemanticStatus
from .effective_values.resolver import classify_source_field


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


class PolicyViewIndex:
    """Keep occurrence-specific policy views attached to their source models."""

    def __init__(self, entries):
        self.entries = tuple(entries)
        self._by_object = {id(policy): view for policy, view in self.entries}

    def get(self, policy):
        if id(policy) not in self._by_object:
            raise ValueError("Policy does not belong to this FortiGate analysis")
        return self._by_object[id(policy)]

    def __deepcopy__(self, memo):
        return type(self)(deepcopy(self.entries, memo))


def _policy_field(policy, field, identity, effective_index):
    value = getattr(policy, field, None)
    evidence = classify_source_field(policy, field)
    labels = {
        EvidenceOrigin.EXPLICIT: "Explicit",
        EvidenceOrigin.DERIVED: "Present without explicit provenance",
        EvidenceOrigin.UNSET: "Explicitly unset",
        EvidenceOrigin.MALFORMED: "Malformed source",
    }
    if evidence.origin in labels:
        status = evidence.status
        allowed = {"action": {"accept", "deny", "ipsec"}, "status": {"enable", "disable"}}[field]
        if status is SemanticStatus.RESOLVED and value not in allowed:
            status = SemanticStatus.UNSUPPORTED
        return PolicyFieldSemantic(value, value if status is SemanticStatus.RESOLVED else None,
                                   labels[evidence.origin], status.name)
    if identity is not None and effective_index is not None:
        status, fact = effective_index.resolve_fact(identity, field)
        if status is ResolutionStatus.AMBIGUOUS:
            return PolicyFieldSemantic(value, None, "Ambiguous default evidence", "AMBIGUOUS")
        if status is ResolutionStatus.RESOLVED:
            return PolicyFieldSemantic(value, str(fact.value), "FortiOS documented default", "RESOLVED", fact.reference)
    return PolicyFieldSemantic(value, None, "Not established", "UNRESOLVED")


def policy_semantics(policy, *, identity=None, effective_index=None) -> PolicySemanticView:
    """Resolve configured fields without treating display defaults as evidence."""
    action = _policy_field(policy, "action", identity, effective_index)
    status = _policy_field(policy, "status", identity, effective_index)
    state = {"enable": "ACTIVE", "disable": "DISABLED"}.get(status.effective_value, "UNRESOLVED")
    has_v4 = bool(policy.srcaddr or policy.dstaddr)
    has_v6 = bool(policy.srcaddr6 or policy.dstaddr6)
    family = "mixed" if has_v4 and has_v6 else "ipv6" if has_v6 else "ipv4" if has_v4 else "unresolved"
    return PolicySemanticView(action, status, state, family)
