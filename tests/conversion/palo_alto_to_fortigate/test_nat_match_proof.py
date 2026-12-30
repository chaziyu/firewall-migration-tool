from types import SimpleNamespace

from fwmigrate.conversion.palo_alto_to_fortigate.planning.match_overlap import resolve_address_set
from fwmigrate.conversion.palo_alto_to_fortigate.planning.nat import _same_single_host
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope


def test_host_aliases_and_ambiguous_objects():
    scope = PANSourceScope(kind="vsys", name="vsys1", device_name="fw")
    def host(name, ip):
        return SimpleNamespace(name=name, ip_netmask=ip, ip_range=None, raw_extra={}, scope=scope)
    source = SimpleNamespace(objects=SimpleNamespace(addresses=[host("public", "192.0.2.5/32"), host("alias", "192.0.2.5"),
                                       host("network", "192.0.2.0/24")], address_groups=[]))
    ctx = SimpleNamespace(source=source, scope=scope)
    assert _same_single_host(ctx, ["public"], ["alias"])
    assert not _same_single_host(ctx, ["public"], ["network"])
    source.objects.addresses.append(host("alias", "192.0.2.6/32"))
    assert resolve_address_set(ctx, ["alias"]) is None
    assert not _same_single_host(ctx, ["public"], ["alias"])


def test_overlap_indexes_and_resolution_reuse_preserve_ambiguity_and_cycles():
    from fwmigrate.conversion.palo_alto_to_fortigate.planning.match_overlap import (
        OverlapResult, policies_overlap, resolve_service_set,
    )

    scope = PANSourceScope(kind="vsys", name="vsys1", device_name="fw")
    def host(name, ip):
        return SimpleNamespace(name=name, ip_netmask=ip, ip_range=None, raw_extra={}, scope=scope)

    class CountingList(list):
        scans = 0

        def __iter__(self):
            self.scans += 1
            return super().__iter__()

    addresses = CountingList([host("host", "192.0.2.5/32"),
                              host("ambiguous", "192.0.2.6/32"), host("ambiguous", "192.0.2.7/32")])
    groups = [SimpleNamespace(name="group", static_members=["host"], dynamic_filter=None, raw_extra={}, scope=scope),
              SimpleNamespace(name="cycle", static_members=["cycle"], dynamic_filter=None, raw_extra={}, scope=scope)]
    ctx = SimpleNamespace(source=SimpleNamespace(objects=SimpleNamespace(addresses=addresses, address_groups=groups, services=[], service_groups=[])),
                          scope=scope, overlap_indexes={}, overlap_resolutions={}, predefined_ports={})
    first = resolve_address_set(ctx, ["group"])
    assert first == resolve_address_set(ctx, ["host"])
    assert resolve_address_set(ctx, ["group"]) is first
    assert resolve_address_set(ctx, ["ambiguous"]) is None
    assert resolve_address_set(ctx, ["cycle"]) is None
    assert addresses.scans == 1
    assert resolve_service_set(ctx, ["any"]) == (("*", 1, 65535),)

    # No expensive address or service lookup is needed for proven disjoint zones.
    left = SimpleNamespace(from_zones=["a"], to_zones=["outside"])
    right = SimpleNamespace(from_zones=["b"], to_zones=["outside"])
    assert policies_overlap(ctx, left, right) is OverlapResult.DISJOINT
