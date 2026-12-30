import pytest

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


@pytest.mark.parametrize('version,expected', [(None, 0), ('7.4.6', 1), ('7.4.5', 0), ('7.6.0', 0)])
def test_cli_bounds_require_exact_reviewed_release(version, expected):
    header = f'#config-version=FG100E-{version}-FW-build2573-240511\n' if version else ''
    analysis = FortiGateSourceReporter().analyze_source(
        header + 'config firewall schedule onetime\n edit test\n set expiration-days 101\n next\nend\n')
    findings = [f for f in analysis.validation.findings if f.issue.message.startswith('FortiOS 7.4.6:')]
    assert len(findings) == expected
    if findings:
        assert findings[0].evidence.version == '7.4.6'
