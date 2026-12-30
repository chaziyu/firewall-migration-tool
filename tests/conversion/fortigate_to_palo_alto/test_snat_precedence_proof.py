from types import SimpleNamespace

from fwmigrate.conversion.fortigate_to_palo_alto.planning.snat_precedence import SourceAddressProof
from fwmigrate.conversion.fortigate_to_palo_alto.planning.policies import snat_precedence_warnings
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.model.firewall.config import FGFirewallConfig
from fwmigrate.vendors.fortigate.model.objects.config import FGObjectConfig
from fwmigrate.vendors.fortigate.model.objects.address import FGAddress, FGAddressGroup


def policy(number, names, nat, **extra):
    fields = dict(vdom="root", policy_id=number, name=str(number), srcaddr=names, nat=nat,
                  action="accept", status="enable", srcintf=["inside"], dstintf=["outside"])
    fields.update(extra)
    return SimpleNamespace(**fields)


def source(*policies, groups=(), addresses=None):
    return FortiGateConfig.model_construct(
        firewall=FGFirewallConfig.model_construct(firewall_policies=policies),
        objects=FGObjectConfig.model_construct(addresses=addresses if addresses is not None else [
        FGAddress(name="left", type="ipmask", subnet="10.0.1.0 255.255.255.0"),
        FGAddress(name="right", type="ipmask", subnet="10.0.2.0 255.255.255.0"),
        FGAddress(name="shared", type="iprange", start_ip="10.0.1.255", end_ip="10.0.2.0"),
    ], address_groups=groups),
    )


def test_same_zone_disjoint_source_snat_can_proceed():
    a, b = policy(1, ["left"], "disable"), policy(2, ["right"], "enable")
    cfg = source(a, b)
    assert SourceAddressProof(cfg).disjoint(a, b)
    zone = SimpleNamespace(target_zone="trust")
    options = SimpleNamespace(interfaces={"root": {"inside": zone, "outside": zone}})
    assert snat_precedence_warnings(cfg, options) == {}


def test_overlap_unknown_negation_and_duplicate_names_still_block():
    a, b = policy(1, ["left"], "disable"), policy(2, ["shared"], "enable")
    cfg = source(a, b)
    proof = SourceAddressProof(cfg)
    assert not proof.disjoint(a, b)
    assert not proof.disjoint(a, policy(2, ["missing"], "enable"))
    assert not proof.disjoint(a, policy(2, ["right"], "enable", srcaddr_negate="enable"))
    assert not proof.disjoint(a, policy(2, ["right"], "enable", internet_service_src="enable"))
    cfg.objects.addresses.append(FGAddress(name="right", type="ipmask", subnet="10.0.1.0 255.255.255.0"))
    assert not SourceAddressProof(cfg).disjoint(a, policy(2, ["right"], "enable"))


def test_static_nested_group_and_cycles():
    groups = [FGAddressGroup(name="nested", members=["right"]), FGAddressGroup(name="group", members=["nested"]),
              FGAddressGroup(name="loop", members=["loop"])]
    cfg = source(groups=groups)
    proof = SourceAddressProof(cfg)
    a = policy(1, ["left"], "disable")
    assert proof.disjoint(a, policy(2, ["group"], "enable"))
    assert not proof.disjoint(a, policy(2, ["loop"], "enable"))
