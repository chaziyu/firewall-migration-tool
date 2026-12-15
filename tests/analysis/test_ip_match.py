import pytest

from fwmigrate.analysis.objects.ip_match import parse_where_used_query, query_matches_ip_text

pytestmark = pytest.mark.fallback


def test_where_used_parses_ipv6_hosts_prefixes_and_ranges():
    host = parse_where_used_query("2001:db8::1")
    prefix = parse_where_used_query("2001:db8::/32")
    address_range = parse_where_used_query("2001:db8::1-2001:db8::10")

    assert host.mode == "ip" and host.ip_version == 6
    assert prefix.mode == "cidr" and prefix.ip_version == 6
    assert address_range.mode == "range" and address_range.ip_version == 6
    assert query_matches_ip_text(host, "2001:db8::1/128") == "exact IP/subnet match"
    assert query_matches_ip_text(host, "2001:db8::/32") == "contained in subnet/range"
    assert query_matches_ip_text(prefix, "2001:db8::1-2001:db8::10") == "contains target IP/subnet"


def test_where_used_ip_match_does_not_cross_address_families_or_accept_reversed_ranges():
    ipv4 = parse_where_used_query("192.0.2.10")
    ipv6 = parse_where_used_query("2001:db8::1")
    assert query_matches_ip_text(ipv4, "2001:db8::/32") is None
    assert query_matches_ip_text(ipv6, "192.0.2.0/24") is None
    assert parse_where_used_query("2001:db8::10-2001:db8::1").mode == "name"
