import io

from openpyxl import load_workbook

from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def test_protocol_settings_are_scoped_accounted_and_reported():
    source = '''config system dns
 set primary 192.0.2.53
end
config system ntp
 set ntpsync enable
 config ntpserver
  edit 1
   set server ntp.example.test
  next
 end
end
config vdom
 edit branch
  config firewall profile-protocol-options
   edit scan
    config http
     set ports 80 8080
     set status disable
     set future-setting retained
     unset scan-bzip2
    end
    config dns
     set status enable
    end
   next
  end
  config antivirus profile
   edit av
    config http
     set av-scan block
    end
   next
  end
 next
 edit other
  config firewall profile-protocol-options
   edit scan
    config http
     set status enable
    end
   next
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    first, second = analysis.extracted.config.protocol_options
    http = first.protocols[0]
    assert (first.vdom, second.vdom) == ("branch", "other")
    assert http.protocol == "http" and http.ports == [80, 8080]
    assert http.status == "disable" and http.raw_extra["future-setting"] == "retained"
    assert "scan-bzip2" in http.unset_fields
    assert second.protocols[0].status == "enable"
    report = reporter.build_preview(analysis)
    records = report["sections"]["source_inventory"]
    for path in ("system dns", "system ntp", "system ntp ntpserver", "antivirus profile http", "firewall profile-protocol-options http", "firewall profile-protocol-options dns"):
        rows = [row for row in records if row["source_path"] == path]
        assert rows and all(row["extraction_status"].startswith("TYPED") for row in rows)
    assert report["sections"]["protocol_options"][0]["protocols"][0]["status"] == "disable"
    assert report["sections"]["antivirus_profiles"][0]["protocols"][0]["av_scan"] == "block"
    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    output.seek(0)
    workbook = load_workbook(output, data_only=True)
    for sheet, expected in (("Protocol Options", "8080"), ("Antivirus Profiles", "block")):
        values = [str(cell.value) for row in workbook[sheet].iter_rows(min_row=4) for cell in row]
        assert any(expected in value for value in values)


def test_repeated_protocol_profiles_merge_child_commands():
    source = '''config firewall profile-protocol-options
 edit scan
  config http
   set status enable
   set ports 80
  end
 next
 edit scan
  config http
   set status disable
   unset ports
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    assert len(analysis.extracted.config.protocol_options) == 1
    http = analysis.extracted.config.protocol_options[0].protocols[0]
    assert http.status == "disable" and http.ports == [] and "ports" in http.unset_fields
    assert len([r for r in analysis.extracted.source_objects if r.source_path.endswith("options http")]) == 2


def test_dlp_filepattern_accepts_symbolic_and_numeric_types():
    source = '''config dlp filepattern
 edit 1
  config entries
   edit test
    set file-type bat 7
   next
  end
 next
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    entry = analysis.extracted.config.dlp_dependencies[0].children[0]
    assert entry.file_type == ["bat", 7]
    assert "unparsed_file-type" not in entry.raw_extra
    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    output.seek(0)
    workbook = load_workbook(output, data_only=True)
    assert any("bat" in str(cell.value) for row in workbook["DLP Dependencies"].iter_rows(min_row=4) for cell in row)


def test_network_settings_and_collector_reach_preview_and_excel():
    source = '''config system interface
 edit port1
  set netflow-sampler both
  set speed 1000full
  set src-check disable
  set secondary-IP enable
  set ip-managed-by-fortiipam disable
 next
end
config system netflow
 config collectors
  edit 1
   set collector-ip 192.0.2.4
   set collector-port 2055
  next
 end
end
config vpn ipsec phase1-interface
 edit tunnel
  set peertype any
  set net-device disable
  set transport tcp
 next
end
config system sdwan
 config health-check
  edit test
   set probe-timeout 1000
  next
 end
end
'''
    reporter = FortiGateSourceReporter()
    analysis = reporter.analyze_source(source)
    config = analysis.extracted.config
    assert config.interfaces[0].netflow_sampler == "both"
    assert config.interfaces[0].secondary_ip == "enable"
    assert config.interfaces[0].raw_extra["secondary-IP"] == "enable"
    assert config.interfaces[0].raw_extra["src-check"] == "disable"
    assert config.system_netflow[0].collectors[0].collector_port == 2055
    assert config.ipsec_phase1[0].transport == "tcp"
    assert config.ipsec_phase1[0].raw_extra["transport"] == "tcp"
    assert config.sdwans[0].health_checks[0].probe_timeout == 1000
    report = reporter.build_preview(analysis)
    assert report["sections"]["vpn_tunnels"][0]["transport"] == "tcp"
    assert report["sections"]["system_netflow"][0]["collectors"][0]["collector_port"] == 2055
    output = io.BytesIO()
    reporter.export_excel(analysis, output)
    output.seek(0)
    workbook = load_workbook(output, data_only=True)
    for sheet, value in (("Interfaces", "both"), ("VPN Tunnels", "tcp"), ("SD-WAN Health Checks", 1000), ("NetFlow Collectors", 2055)):
        assert any(cell.value == value for row in workbook[sheet].iter_rows(min_row=4) for cell in row)


def test_netflow_repeated_collector_edits_merge_and_stay_scoped():
    source = '''config vdom
 edit branch
  config system netflow
   config collectors
    edit 1
     set collector-ip 192.0.2.1
     set collector-port 2055
    next
    edit 1
     set collector-port 9995
    next
   end
  end
 next
 edit other
  config system netflow
   config collectors
    edit 1
     set collector-ip 198.51.100.1
    next
   end
  end
 next
end
'''
    analysis = FortiGateSourceReporter().analyze_source(source)
    branch, other = analysis.extracted.config.system_netflow
    assert branch.vdom == "branch" and other.vdom == "other"
    assert len(branch.collectors) == 1
    assert (branch.collectors[0].collector_ip, branch.collectors[0].collector_port) == ("192.0.2.1", 9995)
    assert other.collectors[0].collector_ip == "198.51.100.1"
    assert len([r for r in analysis.extracted.source_objects if r.source_path == "system netflow collectors"]) == 3
