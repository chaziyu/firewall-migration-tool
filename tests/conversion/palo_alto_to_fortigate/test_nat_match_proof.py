from types import SimpleNamespace

from fwmigrate.conversion.palo_alto_to_fortigate.planning.match_overlap import resolve_address_set
from fwmigrate.conversion.palo_alto_to_fortigate.planning.nat import _same_single_host
from fwmigrate.vendors.palo_alto.source_model import PANScope


def test_host_aliases_and_ambiguous_objects():
    scope = PANScope(kind="vsys", name="vsys1", device_name="fw")
    def host(name, ip):
        return SimpleNamespace(name=name, ip_netmask=ip, ip_range=None, raw_extra={}, scope=scope)
    source = SimpleNamespace(addresses=[host("public", "192.0.2.5/32"), host("alias", "192.0.2.5"),
                                       host("network", "192.0.2.0/24")], address_groups=[])
    ctx = SimpleNamespace(source=source, scope=scope)
    assert _same_single_host(ctx, ["public"], ["alias"])
    assert not _same_single_host(ctx, ["public"], ["network"])
    source.addresses.append(host("alias", "192.0.2.6/32"))
    assert resolve_address_set(ctx, ["alias"]) is None
    assert not _same_single_host(ctx, ["public"], ["alias"])
