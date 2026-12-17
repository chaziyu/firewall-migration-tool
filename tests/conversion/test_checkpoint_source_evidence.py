from types import SimpleNamespace as N
from fwmigrate.conversion.checkpoint_source_evidence import install_applicability, evaluate_traffic_scope


def test_install_on_never_falls_back_from_wrong_uid():
    gateway = N(uid="g1", name="gateway")
    other = N(uid="g2", name="other")
    devices = (gateway, other)
    assert install_applicability([{"uid": "wrong", "name": "gateway"}], gateway, devices) is None
    assert install_applicability([{"uid": "g2", "name": "other"}], gateway, devices) is False
    assert install_applicability(["Policy Targets"], gateway, devices, [{"uid": "g1"}]) is True
    assert install_applicability(["Policy Targets"], gateway, devices, []) is None
    assert install_applicability(["Any"], gateway, devices) is True


def test_scope_excludes_other_gateway_and_blocks_automatic_nat():
    gateway = N(uid="g1", name="gateway")
    other = N(uid="g2", name="other")
    good = N(enabled=True, install_on=["Policy Targets"])
    excluded = N(enabled=True, install_on=[{"uid": "g2"}])
    package = N(installation_targets=[{"uid":"g1"}], access_layers=["network"])
    cleanup = N(status="explicit", action="drop")
    entries = tuple(N(source_rule=row, issues=(), inline_depth=0) for row in (good, excluded))
    view = N(gateway=gateway, package=package, ordered_layers=(N(),), layer_cleanups=(cleanup,),
             completeness=N(missing_evidence=(), incomplete_commands=()),
             applicable_traversal_entries=entries[:1], excluded_traversal_entries=entries[1:],
             unresolved_install_on_entries=())
    known = N(complete=True, unknown=False)
    derived = N(policy_completeness=known, nat_completeness=known)
    config = N(gateways=[gateway, other], clusters=[], hosts=[], networks=[], address_ranges=[])
    scope = evaluate_traffic_scope(config, derived, view, (good, excluded), (), lambda row: True)
    assert scope.access_rules == (good,) and scope.excluded == 1 and not scope.blockers
    config.hosts.append(N(nat_settings={"auto-rule":True,"method":"hide"}))
    scope = evaluate_traffic_scope(config, derived, view, (good, excluded), (), lambda row: True)
    assert "AUTOMATIC_OBJECT_NAT_REQUIRES_RECONCILIATION" in scope.blockers
    view.ordered_layers = (N(), N())
    assert "EFFECTIVE_SINGLE_DROP_LAYER_UNVERIFIED" in evaluate_traffic_scope(config, derived, view, (good, excluded), (), lambda row: True).blockers


def test_inline_scope_requires_verified_parent_and_cleanup():
    from fwmigrate.conversion.checkpoint_source_evidence import _inline_links
    root = N(uid="root",name="root",firewall=True,applications_and_url_filtering=False)
    child = N(uid="child",name="child",firewall=True,applications_and_url_filtering=False)
    parent = N(uid="parent",enabled=True,inline_layer="child")
    leaf = N(uid="leaf",enabled=True,layer_uid="child",layer="child")
    a = N(source_rule=parent,issues=(),inline_depth=0,layer_uid="root")
    b = N(source_rule=leaf,issues=(),inline_depth=1,layer_uid="child",parent_rule_uid="parent",parent_layer_uid="root")
    config = N(access_layers=[root,child])
    view = N(ordered_layers=(root,),package=N(access_layers=["root"]),completeness=N(complete=True),
             applicable_traversal_entries=(a,b),excluded_traversal_entries=(),unresolved_install_on_entries=(),
             layer_cleanups=(N(layer_uid="root",status="explicit",action="drop"),N(layer_uid="child",status="explicit",action="drop")))
    assert _inline_links(config,view,[parent,leaf],lambda row:True) == (("parent","child"),)
    b.parent_rule_uid = "different"
    assert _inline_links(config,view,[parent,leaf],lambda row:True) is None
    b.parent_rule_uid = "parent"
    view.layer_cleanups[1].action = "accept"
    assert _inline_links(config,view,[parent,leaf],lambda row:True) is None
