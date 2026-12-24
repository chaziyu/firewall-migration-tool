from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source
from fwmigrate.vendors.cisco_asa.transcript import clean_cisco_asa_transcript


def test_clean_cisco_asa_transcript_returns_clean_config_unchanged():
    clean = (
        "ASA Version 9.16(4)\n"
        "hostname fw1\n"
        "interface GigabitEthernet0/0\n"
        " nameif outside\n"
        " security-level 0\n"
        " ip address 192.0.2.1 255.255.255.0\n"
    )
    assert clean_cisco_asa_transcript(clean) is clean
    crlf = clean.replace("\n", "\r\n")
    assert clean_cisco_asa_transcript(crlf) is crlf


def test_clean_cisco_asa_transcript_strips_prompts_pagers_and_preserves_changeto():
    raw = (
        "ASA/pri/act# terminal pager 0\r\n"
        "ASA/pri/act# show running-config\r\n"
        "\x1b[0mASA Version 9.16(4)\r\n"
        "interface GigabitEthernet0/0\r\n"
        " nameif outside\r\n"
        "<--- More --->\r              \r"
        " security-level 0\r\n"
        "ASA/admin# changeto context ctx1\r\n"
        "ASA/ctx1/act# show running-config\r\n"
        "object network web\r\n"
        "---More---\r\n"
        " host 10.0.0.10\r\n"
        "ASA/ctx1/act# \r\n"
    ).replace("---More---", "--More--")
    cleaned = clean_cisco_asa_transcript(raw)
    assert clean_cisco_asa_transcript(cleaned) == cleaned
    assert "<--- More --->" not in cleaned
    assert "--More--" not in cleaned
    assert "\x1b" not in cleaned
    assert "changeto context ctx1\n" in cleaned
    assert "ASA/pri/act#" not in cleaned

    result = extract_cisco_asa_source(raw)
    assert any(item.name == "GigabitEthernet0/0" and item.security_level == 0 for item in result.config.interfaces)
    assert any(obj.name == "web" and obj.source_context == "ctx1" for obj in result.config.network_objects)
