"""Native FortiOS snapshot evidence is scoped and independent of conversion."""

from dataclasses import replace

import pytest

from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.source_metadata import capture_source_metadata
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
    assert analysis.extracted.config.vpn.ipsec_phase2[0].keylifeseconds is None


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


def test_duplicate_vdom_sections_remain_ambiguous():
    source = (HEADER.replace(":vdom=0:", ":vdom=1:")
              + "config global\n" + GLOBAL + "end\n"
              + "config vdom\n edit root\n" + VDOM
              + " next\n edit root\n" + VDOM[VDOM.index("config vpn"):] + " next\nend\n")
    result = metadata(source)
    assert not result.native_backup_vdoms
    assert any("duplicate" in reason for _, _, reason in result.native_backup_rejections)


def test_native_evidence_name_lookups_do_not_grow_per_vdom():
    class CountingNames(dict):
        calls = 0

        def get(self, key, default=None):
            self.calls += 1
            return super().get(key, default)

    def lookup_count(domains):
        source = (HEADER.replace(":vdom=0:", ":vdom=1:")
                  + "config global\n" + GLOBAL + "end\nconfig vdom\n"
                  + "".join(f"edit v{i}\n{VDOM}next\n" for i in range(domains))
                  + "end\n")
        tree = parse_fortigate_config(source)
        try:
            index = SectionIndex.build(tree)
            names = CountingNames(index.by_name)
            result = capture_source_metadata(tree, index=replace(index, by_name=names))
            assert len(result.native_backup_vdoms) == domains
            return names.calls
        finally:
            release = getattr(tree, "release", None)
            if callable(release):
                release()

    assert lookup_count(2) == lookup_count(40)


@pytest.mark.parametrize("compact", [False, True])
@pytest.mark.parametrize("source", [
    BACKUP.replace("#config-version=", "# config-version = ").replace("#conf_file_ver=", "# conf_file_ver = "),
    BACKUP.replace("#buildno=1234", "#buildno=01234"),
    BACKUP.replace("#buildno=1234\n", ""),
    BACKUP.replace("#global_vdom=1\n", ""),
    BACKUP.replace("config system global\n set hostname synthetic\nend\n", ""),
    BACKUP.replace("config firewall policy\nend\n", ""),
])
def test_native_backup_layout_variants(source, compact):
    result = metadata(source, compact=compact)
    assert result.native_backup_vdoms == ("root",)
    assert set(result.vpn_snapshot_records) == {
        ("root", "ipsec_phase1", "branch"), ("root", "ipsec_phase2", "child"),
    }
    assert not result.native_backup_rejections


def test_incomplete_backup_reports_reason_without_header_values():
    result = metadata(BACKUP.replace("#buildno=1234", "#buildno=987654"))
    assert not result.native_backup_vdoms
    assert not result.vpn_snapshot_records
    assert result.native_backup_rejections == (("source", "backup", "conflicting or invalid buildno header"),)
    assert "987654" not in str(result.native_backup_rejections)


@pytest.mark.parametrize("compact", [False, True])
def test_unrelated_patch_does_not_invalidate_other_snapshot_records(compact):
    source = BACKUP.replace(" edit child\n", " edit patched\n  append proposal aes256-sha256\n next\n edit child\n")
    result = metadata(source, compact=compact)
    assert not result.native_backup_vdoms
    assert set(result.vpn_snapshot_records) == {
        ("root", "ipsec_phase1", "branch"), ("root", "ipsec_phase2", "child"),
    }
    assert any("patched" in reason for _, _, reason in result.native_backup_rejections)


def test_explicitly_scoped_vdom_only_backup():
    source = (HEADER.replace(":vdom=0:", ":vdom=1:").replace("#global_vdom=1", "#global_vdom=0")
              + "config vdom\n edit branch-vdom\n" + VDOM + " next\nend\n")
    assert metadata(source).native_backup_vdoms == ("branch-vdom",)
    assert not metadata(source + "config vdom\n edit other\n next\nend\n").native_backup_vdoms
