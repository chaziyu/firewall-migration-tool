"""Native FortiOS snapshot evidence is scoped and independent of conversion."""

import pytest

from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


HEADER = """#config-version=FGTTEST-7.2.13-FW-build1234-260101:opmode=0:vdom=0:user=synthetic
#conf_file_ver=123456789
#buildno=1234
#global_vdom=1
"""
GLOBAL = """config system global
 set hostname synthetic
end
config system interface
 edit wan
  set type physical
 next
end
"""
VDOM = """config firewall address
 edit sample
  set subnet 192.0.2.0 255.255.255.0
 next
end
config firewall policy
end
config vpn ipsec phase1-interface
 edit branch
  set interface wan
  set proposal aes256-sha256
 next
end
config vpn ipsec phase2-interface
 edit child
  set phase1name branch
  set proposal aes256-sha256
 next
end
"""
BACKUP = HEADER + GLOBAL + VDOM


def metadata(text, *, compact=False):
    return extract_fortigate_config(parse_fortigate_config(text, compact=compact)).source_metadata


@pytest.mark.parametrize("compact", [False, True])
def test_recognizes_scoped_native_backup_structure(compact):
    result = metadata(BACKUP, compact=compact)
    assert result.fortios_version == "7.2.13"
    assert result.native_backup_vdoms == ("root",)
    analysis = FortiGateSourceReporter().analyze_source(BACKUP)
    assert analysis.derived.native_backup_vdoms == ("root",)
    assert analysis.extracted.config.ipsec_phase2[0].keylifeseconds is None


@pytest.mark.parametrize("source", [
    HEADER.splitlines(keepends=True)[0] + GLOBAL + VDOM,
    HEADER + VDOM,
    BACKUP.replace("#buildno=1234", "#buildno=4321"),
    BACKUP.replace("#global_vdom=1", "#global_vdom=0"),
    BACKUP.replace("#conf_file_ver=123456789", "#conf_file_ver=unknown"),
    BACKUP + VDOM,
    BACKUP.replace(" set proposal aes256-sha256", " append proposal aes256-sha256"),
    BACKUP + "diagnose sys status\n",
])
@pytest.mark.parametrize("compact", [False, True])
def test_partial_or_ambiguous_snapshots_have_no_backup_evidence(source, compact):
    assert metadata(source, compact=compact).native_backup_vdoms == ()


def test_multi_vdom_backup_only_infers_complete_scoped_tables():
    source = (HEADER.replace(":vdom=0:", ":vdom=1:")
              + "config global\n" + GLOBAL + "end\n"
              + "config vdom\n edit root\n" + VDOM
              + " next\n edit partial\n"
              + "config vpn ipsec phase1-interface\n edit branch\n next\nend\n"
              + " next\nend\n")
    assert metadata(source).native_backup_vdoms == ("root",)
