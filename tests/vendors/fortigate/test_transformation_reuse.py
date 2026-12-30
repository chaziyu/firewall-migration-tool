from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.vendors.fortigate.transform.vpn.ssl_vpn import build_ssl_vpn_observations


def test_shared_indexes_and_nat_mode_are_built_once_per_analysis():
    analysis = FortiGateSourceReporter().analyze_source(
        "config system settings\n    set ngfw-mode profile-based\n    set central-nat disable\nend\n"
    )
    counts = analysis.derived.transformation_context.work_counts
    assert counts["effective_value_index_builds"] == 1
    assert counts["nat_mode_derivations"] == 1


def test_ssl_projection_is_computed_once_and_cache_is_analysis_local():
    reporter = FortiGateSourceReporter()
    first = reporter.analyze_source("config vpn ssl settings\n    set status disable\nend\n")
    second = reporter.analyze_source("config vpn ssl settings\n    set status disable\nend\n")
    first_context = first.derived.transformation_context
    second_context = second.derived.transformation_context
    assert first_context is not second_context
    build_ssl_vpn_observations(first.extracted.config, context=first_context)
    build_ssl_vpn_observations(first.extracted.config, context=first_context)
    assert first_context.work_counts["memo_builds:ssl_vpn_observations"] == 1
    assert first_context.work_counts["memo_hits"] == 1
    assert "memo_builds:ssl_vpn_observations" not in second_context.work_counts
