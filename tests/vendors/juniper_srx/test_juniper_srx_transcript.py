from fwmigrate.vendors.juniper_srx.source_report import extract_juniper_source
from fwmigrate.vendors.juniper_srx.transcript import clean_junos_transcript


def test_clean_junos_transcript_returns_clean_config_unchanged():
    clean_set = (
        "# comment\n"
        "set system host-name srx1\n"
        "set security zones security-zone trust\n"
    )
    clean_hier = (
        "/* header */\n"
        "system {\n"
        "    host-name srx1;\n"
        "}\n"
    )
    assert clean_junos_transcript(clean_set) is clean_set
    assert clean_junos_transcript(clean_hier) is clean_hier


def test_clean_junos_transcript_preserves_line_numbers_and_idempotency():
    raw = (
        "{primary:node0}[edit]\r\n"
        "admin@srx-01# show | display set | no-more\r\n"
        "\x1b[0mset system host-name srx-01\r\n"
        "---(more 42%)---\r               \r"
        "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24\r\n"
        "---(more)---\r\n"
        "set security zones security-zone untrust interfaces ge-0/0/0.0\r\n"
        "{primary:node0}[edit]\r\n"
        "admin@srx-01# \r\n"
    )
    cleaned = clean_junos_transcript(raw)
    assert clean_junos_transcript(cleaned) == cleaned
    lines = cleaned.splitlines()
    assert len(lines) == 8
    assert lines[0] == ""
    assert lines[1] == ""
    assert lines[2] == "set system host-name srx-01"
    assert lines[3] == "set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24"
    assert lines[4] == ""
    assert lines[5] == "set security zones security-zone untrust interfaces ge-0/0/0.0"
    assert lines[6] == ""
    assert lines[7] == ""

    result = extract_juniper_source(raw)
    assert result.source_format == "junos_display_set"
    root = result.config.get_context("root")
    assert "ge-0/0/0" in root.interfaces
    assert "untrust" in root.zones
