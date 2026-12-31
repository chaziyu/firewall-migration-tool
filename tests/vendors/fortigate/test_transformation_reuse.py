from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def test_shared_indexes_and_nat_mode_are_built_once_per_analysis():
    analysis = FortiGateSourceReporter().analyze_source(
        "config system settings\n    set ngfw-mode profile-based\n    set central-nat disable\nend\n"
    )
    counts = analysis.derived.transformation_context.work_counts
    assert counts["effective_value_index_builds"] == 1
    assert counts["nat_mode_derivations"] == 1


def test_ssl_projection_is_analysis_local():
    reporter = FortiGateSourceReporter()
    first = reporter.analyze_source("config vpn ssl settings\n    set status disable\nend\n")
    second = reporter.analyze_source("config vpn ssl settings\n    set status disable\nend\n")
    assert first.derived.ssl_vpn_observations == second.derived.ssl_vpn_observations
    assert first.derived.ssl_vpn_observations is not second.derived.ssl_vpn_observations
