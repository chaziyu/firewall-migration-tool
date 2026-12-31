from fwmigrate.vendors.fortigate.model.common.scope import FGSourceScope
from fwmigrate.vendors.fortigate.model.common.source_identity import FGSourceIdentity
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.network.sdwan import FGSDWANMember, FGSDWANSettings
from fwmigrate.vendors.fortigate.model.switching.managed_switch import FGManagedSwitch
from fwmigrate.vendors.fortigate.relationships.references import ReferenceIndex, ReferenceKind, ResolutionStatus
from tests.support.fortigate import build_reference_index


ROOT = FGSourceScope(kind="vdom", vdom="root")
BRANCH = FGSourceScope(kind="vdom", vdom="branch")
GLOBAL = FGSourceScope(kind="global")
UNKNOWN = FGSourceScope(kind="unknown")


def _identity(scope: FGSourceScope, path: str, name: str | None) -> FGSourceIdentity:
    return FGSourceIdentity(scope, path, name)


def test_resolution_keeps_scope_exact_and_compatibility_adapters_agree():
    root_target = object()
    branch_target = object()
    global_target = object()
    index = ReferenceIndex()
    index.add(ReferenceKind.ADDRESS, vdom="root", scope=ROOT, name="shared", target=root_target)
    index.add(ReferenceKind.ADDRESS, vdom="branch", scope=BRANCH, name="shared", target=branch_target)
    index.add(ReferenceKind.ADDRESS, vdom=None, scope=GLOBAL, name="shared", target=global_target)

    root = index.resolve(scope=ROOT, name="shared", kinds=(ReferenceKind.ADDRESS,))
    branch = index.resolve(scope=BRANCH, name="shared", kinds=(ReferenceKind.ADDRESS,))
    global_result = index.resolve(scope=GLOBAL, name="shared", kinds=(ReferenceKind.ADDRESS,))

    assert root.status is ResolutionStatus.RESOLVED and root.target is root_target
    assert branch.status is ResolutionStatus.RESOLVED and branch.target is branch_target
    assert global_result.status is ResolutionStatus.RESOLVED and global_result.target is global_target
    assert index.resolve(scope=UNKNOWN, name="shared", kinds=(ReferenceKind.ADDRESS,)).status is ResolutionStatus.SCOPE_UNVERIFIED
    assert index.resolve(scope=ROOT, name="absent", kinds=(ReferenceKind.ADDRESS,)).status is ResolutionStatus.MISSING
    assert index.resolve_any_in_scope(scope=ROOT, name="shared", kinds=(ReferenceKind.ADDRESS,)).target is root_target
    assert index.lookup(ReferenceKind.ADDRESS, scope=ROOT, name="shared") == ("Resolved", root_target)
    assert index.lookup(ReferenceKind.ADDRESS, scope=UNKNOWN, name="shared") == ("Scope unverified", None)


def test_resolution_retains_distinct_candidates_when_source_identities_collide():
    identity = _identity(ROOT, "firewall address", "same")
    first = object()
    second = object()
    index = ReferenceIndex()
    index.add(ReferenceKind.ADDRESS, vdom="root", scope=ROOT, name="same", target=first, target_identity=identity)
    index.add(ReferenceKind.ADDRESS, vdom="root", scope=ROOT, name="same", target=second, target_identity=identity)

    resolution = index.resolve(scope=ROOT, name="same", kinds=(ReferenceKind.ADDRESS,))

    assert resolution.status is ResolutionStatus.AMBIGUOUS
    assert resolution.candidate_count == 2
    assert resolution.candidates == (identity, identity)
    assert index.lookup(ReferenceKind.ADDRESS, scope=ROOT, name="same") == ("Ambiguous", None)
    assert index.has_duplicate(ReferenceKind.ADDRESS, scope=ROOT, name="same")
    assert len(tuple(index.iter_duplicates())) == 1
    assert index.has_kind(ReferenceKind.ADDRESS)
    assert tuple(index.candidates(ReferenceKind.ADDRESS, scope=ROOT, name="same")) == tuple(
        candidate for _, candidate in index.iter_candidates()
    )
    assert len(tuple(index.iter_visible_keys())) == 1
    assert not any(hasattr(index, legacy_name) for legacy_name in (
        "objects", "scoped_objects", "duplicates", "duplicate_keys", "scoped_duplicates",
    ))


def test_parent_identity_disambiguates_child_keys_without_changing_legacy_lookup():
    parent_a = _identity(ROOT, "system sdwan", "a")
    parent_b = _identity(ROOT, "system sdwan", "b")
    target_a = object()
    target_b = object()
    index = ReferenceIndex()
    index.add(ReferenceKind.SDWAN_MEMBER, vdom="root", scope=ROOT, name="1", target=target_a, parent=parent_a)
    index.add(ReferenceKind.SDWAN_MEMBER, vdom="root", scope=ROOT, name="1", target=target_b, parent=parent_b)

    first = index.resolve(scope=ROOT, name="1", kinds=(ReferenceKind.SDWAN_MEMBER,), parent=parent_a)
    second = index.resolve(scope=ROOT, name="1", kinds=(ReferenceKind.SDWAN_MEMBER,), parent=parent_b)

    assert first.status is ResolutionStatus.RESOLVED and first.target is target_a
    assert second.status is ResolutionStatus.RESOLVED and second.target is target_b
    assert index.resolve(scope=ROOT, name="1", kinds=(ReferenceKind.SDWAN_MEMBER,)).status is ResolutionStatus.AMBIGUOUS
    assert index.lookup(ReferenceKind.SDWAN_MEMBER, scope=ROOT, name="1") == ("Ambiguous", None)
    assert index.has_duplicate(ReferenceKind.SDWAN_MEMBER, scope=ROOT, name="1")


def test_reference_registration_carries_real_sdwan_and_switch_parent_identities():
    sdwan_member = FGSDWANMember(seq_num=1, interface="wan1")
    virtual_link_member = FGSDWANMember(seq_num=1, interface="wan2")
    config = FortiGateConfig(
        network={
            "sdwan_settings": [FGSDWANSettings(vdom="root", members=[sdwan_member])],
            "virtual_wan_links": [FGSDWANSettings(vdom="root", members=[virtual_link_member])],
        },
        switching={
            "managed_switches": [
                FGManagedSwitch(switch_id="SW-A", ports=[{"port_name": "port1"}]),
                FGManagedSwitch(switch_id="SW-B", ports=[{"port_name": "port1"}]),
            ],
        },
    )
    index = build_reference_index(config)
    sdwan_parent = _identity(ROOT, "system sdwan", None)
    virtual_parent = _identity(ROOT, "system virtual-wan-link", None)
    switch_a = _identity(ROOT, "switch-controller managed-switch", "SW-A")
    switch_b = _identity(ROOT, "switch-controller managed-switch", "SW-B")

    first = index.resolve(scope=ROOT, name="1", kinds=(ReferenceKind.SDWAN_MEMBER,), parent=sdwan_parent)
    second = index.resolve(scope=ROOT, name="1", kinds=(ReferenceKind.SDWAN_MEMBER,), parent=virtual_parent)
    first_port = index.resolve(
        scope=ROOT, name="SW-A\x1fport1", kinds=(ReferenceKind.MANAGED_SWITCH_PORT,), parent=switch_a,
    )
    second_port = index.resolve(
        scope=ROOT, name="SW-B\x1fport1", kinds=(ReferenceKind.MANAGED_SWITCH_PORT,), parent=switch_b,
    )

    assert first.status is ResolutionStatus.RESOLVED and first.target is sdwan_member
    assert second.status is ResolutionStatus.RESOLVED and second.target is virtual_link_member
    assert first_port.status is ResolutionStatus.RESOLVED
    assert second_port.status is ResolutionStatus.RESOLVED
    assert first_port.target_identity is not None
    assert second_port.target_identity is not None
    assert first_port.target_identity.parent_objects == ("SW-A",)
    assert second_port.target_identity.parent_objects == ("SW-B",)
    assert index.lookup(ReferenceKind.SDWAN_MEMBER, scope=ROOT, name="1")[0] == "Ambiguous"


def test_family_kinds_and_predefined_references_keep_their_existing_semantics():
    ipv4 = object()
    ipv6 = object()
    index = ReferenceIndex()
    index.add(ReferenceKind.ADDRESS, vdom="root", scope=ROOT, name="shared", target=ipv4)
    index.add(ReferenceKind.ADDRESS6, vdom="root", scope=ROOT, name="shared", target=ipv6)

    assert index.resolve(scope=ROOT, name="shared", kinds=(ReferenceKind.ADDRESS,)).target is ipv4
    assert index.resolve(scope=ROOT, name="shared", kinds=(ReferenceKind.ADDRESS6,)).target is ipv6
    assert index.resolve(scope=ROOT, name="shared", kinds=(ReferenceKind.ADDRESS, ReferenceKind.ADDRESS6)).status is ResolutionStatus.AMBIGUOUS

    built_in = index.resolve(scope=ROOT, name="all", kinds=(ReferenceKind.ADDRESS,))
    assert built_in.status is ResolutionStatus.RESOLVED
    assert built_in.kind is ReferenceKind.ADDRESS and built_in.predefined and built_in.target is None
    legacy = index.resolve_any_in_scope(scope=ROOT, name="all", kinds=(ReferenceKind.ADDRESS,))
    assert legacy is not None and legacy.predefined and legacy.target is None
    assert index.resolve(scope=GLOBAL, name="all", kinds=(ReferenceKind.ADDRESS,)).status is ResolutionStatus.MISSING


def test_same_target_aliases_resolve_independently_and_keep_identity_unavailable_explicit():
    target = object()
    index = ReferenceIndex()
    index.add(ReferenceKind.MANAGED_SWITCH, vdom="root", scope=ROOT, name="SW-A", target=target)
    index.add(ReferenceKind.MANAGED_SWITCH, vdom="root", scope=ROOT, name="SERIAL-A", target=target)

    first = index.resolve(scope=ROOT, name="SW-A", kinds=(ReferenceKind.MANAGED_SWITCH,))
    second = index.resolve(scope=ROOT, name="SERIAL-A", kinds=(ReferenceKind.MANAGED_SWITCH,))
    assert first.status is ResolutionStatus.RESOLVED and first.target is target
    assert second.status is ResolutionStatus.RESOLVED and second.target is target
    assert first.candidates == (None,) and first.candidate_count == 1
    assert not tuple(index.iter_duplicates())
