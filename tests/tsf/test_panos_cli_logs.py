from fwmigrate.tsf.cli_logs import cli_header, parse_cli_log


def parse(kind, lines):
    diagnostics = {}
    rows = list(parse_cli_log(enumerate(lines, 1), f"tmp/cli/logs/show_log_{kind}.txt", diagnostics))
    return rows, diagnostics


def test_system_column_severity_and_redaction():
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}{'Object':33}{'Description'}"
    row = f"{'2026/12/04 12:34:56':20}{'high':9}{'general':26}{'test':33}password=synthetic"
    rows, info = parse("system", [header, "", "=" * 100, row])
    assert info["status"] == "supported"
    assert rows[0]["Timestamp"] == "2026-12-04 12:34:56"
    assert rows[0]["Level"] == "high"
    assert rows[0]["Line"] == rows[0]["EndLine"] == 4
    assert "synthetic" not in str(rows)
    assert rows[0]["File"].endswith("show_log_system.txt")


def test_config_and_globalprotect_wrapping():
    config = f"{'Time':20}{'Host':16}{'Command':10}{'Admin':11}{'Client':7}Result"
    rows, _ = parse("config", [config, "2026/12/04 12:00:00  host change admin web success"])
    assert rows[0]["Category"] == "Config"
    assert rows[0]["Level"] == "unknown"
    gp = f"{'Time':20}{'Portal/Gateway':32}{'Status':16}{'Event':36}{'Region':10}{'Source':7}User"
    rows, info = parse("globalprotect", [
        gp, "Host Name    Client", "2026/12/04 12:00:00  portal", "", " " * 20 + "gateway continuation",
        "tail", "2026/12/04 12:01:00  next",
    ])
    assert info["malformed_rows"] == 0
    assert len(rows) == 2
    assert (rows[0]["Line"], rows[0]["EndLine"]) == (3, 6)
    assert "gateway continuation" in rows[0]["Text"]
    assert rows[0]["Level"] == "unknown"


def test_alarm_header_only_and_csv_rows():
    header = "Time Generated, Receive Time, Type, Description"
    rows, info = parse("alarm", [header, "", "----"])
    assert rows == [] and info["status"] == "supported"
    rows, _ = parse("alarm", [header, "2026/12/04 12:00:00,2026/12/04 12:00:01,alarm,test"])
    assert rows[0]["Timestamp"] == "2026-12-04 12:00:00"
    assert rows[0]["Level"] == "unknown"


def test_unknown_headers_and_invalid_timestamps():
    rows, info = parse("system", ["2026/12/04 12:00:00 high error"])
    assert rows == [] and info["status"] == "unsupported_header"
    header = f"{'Time':20}{'Severity':9}{'Subtype':26}Description"
    rows, info = parse("system", [header, "2026/99/04 12:00:00  high", "unrecognized layout"])
    assert rows[0]["Timestamp"] == ""
    assert info["malformed_rows"] == 2
    assert cli_header("system", "Time Severity Description") is None


def test_globalprotect_combined_user_and_second_header_preserve_aligned_fields():
    header = f"{'Time':20}{'Portal/Gateway':32}{'Status':16}{'Event':36}{'Region':10}Source User"
    secondary = f"{'Host Name':20}{'Public IPv4':20}{'Public IPv6':32}{'Auth Method':16}Error"
    first = f"{'2026/12/04 12:00:00':20}{'portal':32}{'failed':16}{'login':36}{'region':10}operator"
    continuation = f"{'host':20}{'192.0.2.1':20}{'2001:db8::1':32}{'saml':16}failure"
    rows, info = parse("globalprotect", [header, secondary, "=" * 90, first, continuation, "tail"])
    assert info["malformed_rows"] == 0
    assert rows[0]["CLI Source User"] == "operator"
    assert rows[0]["CLI Status"] == "failed"
    assert rows[0]["CLI Host Name"] == "host"
    assert rows[0]["CLI Public IPv4"] == "192.0.2.1"
    assert rows[0]["CLI Public IPv6"] == "2001:db8::1"
    assert rows[0]["CLI Auth Method"] == "saml"
    assert rows[0]["EndLine"] == 6


def test_ambiguous_column_does_not_discard_other_fields():
    header = f"{'Time':20}{'Portal/Gateway':20}{'Status':12}{'Event':20}{'Region':12}Source User"
    line = f"{'2026/12/04 12:00:00':20}{'x' * 21}{'failed':11}{'login':20}{'region':12}operator"
    rows, _ = parse("globalprotect", [header, line])
    assert rows[0]["CLI Portal/Gateway"] == ""
    assert rows[0]["CLI Source User"] == "operator"
    assert rows[0]["CLI Event"] == "login"
