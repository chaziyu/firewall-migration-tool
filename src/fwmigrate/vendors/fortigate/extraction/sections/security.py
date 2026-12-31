"""FortiGate security section declarations."""

from fwmigrate.vendors.fortigate.extraction.security.antivirus import (
    extract_antivirus_profiles,
    extract_antivirus_settings,
)
from fwmigrate.vendors.fortigate.extraction.security.application import (
    extract_application_lists,
)
from fwmigrate.vendors.fortigate.extraction.security.dlp import (
    extract_dlp_configuration,
)
from fwmigrate.vendors.fortigate.extraction.security.dns_filter import (
    extract_dns_domain_filter_tables,
    extract_dns_filter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.file_filter import (
    extract_file_filter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.icap import extract_icap_profiles
from fwmigrate.vendors.fortigate.extraction.security.ips import (
    extract_ips_dos_profiles,
    extract_ips_sensors,
)
from fwmigrate.vendors.fortigate.extraction.security.protocol_options import (
    extract_protocol_options,
)
from fwmigrate.vendors.fortigate.extraction.security.ssl_ssh import (
    extract_ssl_ssh_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.voip import extract_voip_profiles
from fwmigrate.vendors.fortigate.extraction.security.waf import extract_waf_profiles
from fwmigrate.vendors.fortigate.extraction.security.web_filter import (
    extract_url_filter_tables,
    extract_web_filter_profiles,
)
from fwmigrate.vendors.fortigate.model.security.email_filter import FGEmailFilterProfile
from fwmigrate.vendors.fortigate.model.security.ips import FGIPSSettings
from fwmigrate.vendors.fortigate.model.security.profile_group import FGProfileGroup
from fwmigrate.vendors.fortigate.model.security.virtual_patch import (
    FGVirtualPatchProfile,
)
from fwmigrate.vendors.fortigate.model.security.web_filter import (
    FGWebFilterLocalCategory,
    FGWebFilterLocalRating,
    FGWebFilterOverride,
    FGWebFilterSearchEngine,
)

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="dnsfilter profile ftgd-dns",
        cli_overrides=field_shapes(
            lists=("options",),
        ),
        destination=("security", "dns_filter_profiles"),
        identity=None,
        inventory_order=0,
        nested_fields=("ftgd_dns",),
        parent_fields=("name",),
        handler=extract_dns_filter_profiles,
        order=(85, 0),
    )
)

register_section(
    SectionSpec(
        path="dnsfilter profile domain-filter",
        cli_overrides=field_shapes(
            integers=("domain-filter-table",),
        ),
        destination=("security", "dns_filter_profiles"),
        identity=None,
        inventory_order=1,
        nested_fields=("domain_filter",),
        parent_fields=("name",),
        owner="dnsfilter profile ftgd-dns",
    )
)

register_section(
    SectionSpec(
        path="webfilter profile override",
        cli_overrides=field_shapes(
            scalars=("ovrd-scope",),
        ),
        destination=("security", "web_filter_profiles"),
        identity=None,
        inventory_order=2,
        nested_fields=("override_settings",),
        parent_fields=("name",),
        handler=extract_web_filter_profiles,
        order=(78, 0),
    )
)

register_section(
    SectionSpec(
        path="ips settings",
        cli_fields=(
            "ha-session-pickup",
            "ips-packet-quota",
            "packet-log-history",
            "packet-log-memory",
            "packet-log-post-attack",
            "proxy-inline-ips",
        ),
        destination=("security", "ips_settings"),
        identity=None,
        inventory_order=56,
        model=FGIPSSettings,
        mode="config",
        order=(29, 0),
    )
)

register_section(
    SectionSpec(
        path="ips DoS",
        cli_overrides=field_shapes(
            scalars=("comments",),
        ),
        destination=("security", "ips_dos_profiles"),
        inventory_order=98,
        handler=extract_ips_dos_profiles,
        order=(12, 0),
    )
)

register_section(
    SectionSpec(
        path="ips DoS anomaly",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "log-packet",
                "status",
            ),
            integers=("threshold",),
        ),
        destination=("security", "ips_dos_profiles"),
        inventory_order=99,
        nested_fields=("anomalies",),
        parent_fields=("name",),
        owner="ips DoS",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "oversize-log",
                "replacemsg-group",
                "rpc-over-http",
                "switching-protocols-log",
            ),
        ),
        destination=("security", "protocol_options_profiles"),
        inventory_order=106,
        handler=extract_protocol_options,
        order=(16, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options cifs",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=107,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="cifs",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options dns",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=108,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="dns",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options ftp",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=109,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="ftp",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options ftps",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=110,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="ftps",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options http",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=111,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="http",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options https",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=112,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="https",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options imap",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=113,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="imap",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options imaps",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=114,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="imaps",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options mapi",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=115,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="mapi",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options nntp",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=116,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="nntp",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options pop3",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=117,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="pop3",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options pop3s",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=118,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="pop3s",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options smtp",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=119,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="smtp",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options smtps",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=120,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="smtps",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-protocol-options ssh",
        cli_overrides=field_shapes(
            scalars=(
                "inspect-all",
                "scan-bzip2",
                "status",
            ),
            lists=("options",),
            integers=(
                "oversize-limit",
                "uncompressed-nest-limit",
                "uncompressed-oversize-limit",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "protocol_options_profiles"),
        identity=None,
        inventory_order=121,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="ssh",
        owner="firewall profile-protocol-options",
    )
)

register_section(
    SectionSpec(
        path="ips sensor",
        cli_overrides=field_shapes(
            scalars=(
                "block-malicious-url",
                "comment",
                "extended-log",
                "replacemsg-group",
                "scan-botnet-connections",
            ),
        ),
        destination=("security", "ips_sensors"),
        inventory_order=174,
        handler=extract_ips_sensors,
        order=(134, 0),
    )
)

register_section(
    SectionSpec(
        path="ips sensor entries",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "application",
                "default-action",
                "default-status",
                "last-modified",
                "location",
                "log",
                "log-attack-context",
                "log-packet",
                "os",
                "protocol",
                "quarantine",
                "quarantine-expiry",
                "quarantine-log",
                "rate-mode",
                "rate-track",
                "severity",
                "status",
            ),
            lists=("cve",),
            integers=(
                "rate-count",
                "rate-duration",
            ),
            integer_lists=(
                "rule",
                "vuln-type",
            ),
        ),
        destination=("security", "ips_sensors"),
        identity="id",
        inventory_order=175,
        nested_fields=("entries",),
        parent_fields=("name",),
        owner="ips sensor",
    )
)

register_section(
    SectionSpec(
        path="ips sensor entries exempt-ip",
        cli_overrides=field_shapes(
            scalars=(
                "dst-ip",
                "src-ip",
            ),
        ),
        destination=("security", "ips_sensors"),
        identity="id",
        inventory_order=176,
        nested_fields=("entries", "exempt_ips"),
        parent_fields=("name", "id"),
        owner="ips sensor",
    )
)

register_section(
    SectionSpec(
        path="firewall profile-group",
        cli_fields=(
            "application-list",
            "av-profile",
            "casb-profile",
            "cifs-profile",
            "diameter-filter-profile",
            "dlp-profile",
            "dlp-sensor",
            "dnsfilter-profile",
            "emailfilter-profile",
            "file-filter-profile",
            "icap-profile",
            "ips-sensor",
            "ips-voip-filter",
            "profile-protocol-options",
            "sctp-filter-profile",
            "spamfilter-profile",
            "ssh-filter-profile",
            "ssl-ssh-profile",
            "videofilter-profile",
            "virtual-patch-profile",
            "voip-profile",
            "waf-profile",
            "webfilter-profile",
        ),
        destination=("security", "profile_groups"),
        inventory_order=177,
        model=FGProfileGroup,
        order=(135, 0),
    )
)

register_section(
    SectionSpec(
        path="antivirus profile",
        cli_overrides=field_shapes(
            scalars=(
                "analytics-db",
                "av-block-log",
                "av-virus-log",
                "comment",
                "ems-threat-feed",
                "extended-log",
                "external-blocklist-enable-all",
                "feature-set",
                "ftgd-analytics",
                "inspection-mode",
                "mobile-malware-db",
                "outbreak-prevention",
                "outbreak-prevention-archive-scan",
                "replacemsg-group",
                "scan-botnet-connections",
                "scan-mode",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        inventory_order=235,
        handler=extract_antivirus_profiles,
        order=(77, 0),
    )
)

register_section(
    SectionSpec(
        path="antivirus settings",
        cli_overrides=field_shapes(
            scalars=(
                "grayware",
                "machine-learning-detection",
            ),
        ),
        destination=("security", "antivirus_settings"),
        identity=None,
        inventory_order=236,
        handler=extract_antivirus_settings,
        order=(76, 0),
    )
)

register_section(
    SectionSpec(
        path="antivirus profile http",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=237,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="http",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="antivirus profile ftp",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=238,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="ftp",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="antivirus profile imap",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=239,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="imap",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="antivirus profile pop3",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=240,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="pop3",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="antivirus profile smtp",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=241,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="smtp",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="antivirus profile mapi",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=242,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="mapi",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="antivirus profile nntp",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=243,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="nntp",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="antivirus profile cifs",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=244,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="cifs",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="antivirus profile ssh",
        cli_overrides=field_shapes(
            scalars=(
                "av-scan",
                "content-disarm",
                "emulator",
                "executables",
                "external-blocklist",
                "options",
                "outbreak-prevention",
                "quarantine",
            ),
            lists=(
                "archive-block",
                "archive-log",
            ),
        ),
        destination=("security", "antivirus_profiles"),
        identity=None,
        inventory_order=245,
        nested_fields=("protocols",),
        parent_fields=("name",),
        child_filter_field="protocol",
        child_filter_value="ssh",
        owner="antivirus profile",
    )
)

register_section(
    SectionSpec(
        path="webfilter profile",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "extended-log",
                "feature-set",
                "https-replacemsg",
                "inspection-mode",
                "log-all-url",
                "ovrd-perm",
                "post-action",
                "replacemsg-group",
                "web-content-log",
                "web-filter-activex-log",
                "web-filter-applet-log",
                "web-filter-command-block-log",
                "web-filter-cookie-log",
                "web-filter-js-log",
                "web-filter-jscript-log",
                "web-filter-referer-log",
                "web-filter-script-log",
                "web-filter-unknown-log",
                "web-filter-vbs-log",
                "web-ftgd-err-log",
                "web-ftgd-quota-usage",
                "web-invalid-domain-log",
                "web-url-log",
                "wisp",
                "wisp-algorithm",
            ),
            lists=("options",),
        ),
        destination=("security", "web_filter_profiles"),
        inventory_order=246,
        owner="webfilter profile override",
    )
)

register_section(
    SectionSpec(
        path="webfilter profile ftgd-wf",
        cli_overrides=field_shapes(
            scalars=("exempt-quota",),
            lists=(
                "options",
                "ovrd",
            ),
            integers=(
                "max-quota-timeout",
                "rate-crl-urls",
                "rate-css-urls",
                "rate-image-urls",
                "rate-javascript-urls",
            ),
        ),
        destination=("security", "web_filter_profiles"),
        identity=None,
        inventory_order=247,
        nested_fields=("ftgd_wf",),
        parent_fields=("name",),
        owner="webfilter profile override",
    )
)

register_section(
    SectionSpec(
        path="webfilter profile ftgd-wf filters",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "override-replacemsg",
                "warn-duration",
                "warning-prompt",
            ),
            lists=("auth-usr-grp",),
            integers=("category",),
        ),
        destination=("security", "web_filter_profiles"),
        identity="id",
        inventory_order=248,
        nested_fields=("ftgd_filters",),
        parent_fields=("name",),
        owner="webfilter profile override",
    )
)

register_section(
    SectionSpec(
        path="webfilter urlfilter",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "ip-addr-block",
                "ip4-mapped-ip6",
                "name",
                "one-arm-ips-urlfilter",
            ),
        ),
        destination=("security", "url_filter_tables"),
        identity="id",
        inventory_order=249,
        handler=extract_url_filter_tables,
        order=(80, 0),
    )
)

register_section(
    SectionSpec(
        path="webfilter urlfilter entries",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "antiphish-action",
                "dns-address-family",
                "exempt",
                "referrer-host",
                "status",
                "type",
                "url",
                "web-proxy-profile",
            ),
        ),
        destination=("security", "url_filter_tables"),
        identity="id",
        inventory_order=250,
        nested_fields=("entries",),
        parent_fields=("id",),
        owner="webfilter urlfilter",
    )
)

register_section(
    SectionSpec(
        path="dnsfilter domain-filter",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "name",
            ),
        ),
        destination=("security", "dns_domain_filter_tables"),
        identity="id",
        inventory_order=251,
        handler=extract_dns_domain_filter_tables,
        order=(81, 0),
    )
)

register_section(
    SectionSpec(
        path="dnsfilter domain-filter entries",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "domain",
                "status",
                "type",
            ),
        ),
        destination=("security", "dns_domain_filter_tables"),
        identity="id",
        inventory_order=252,
        nested_fields=("entries",),
        parent_fields=("id",),
        owner="dnsfilter domain-filter",
    )
)

register_section(
    SectionSpec(
        path="dlp sensitivity",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "eval",
                "feature-set",
                "file-pattern",
                "filepattern",
                "match-type",
                "pattern",
                "protocol",
                "replacemsg-group",
                "severity",
                "status",
                "transform",
                "verify",
            ),
            lists=(
                "proto",
                "sensor",
                "summary-proto",
            ),
            integers=("look-back",),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=253,
        filter_field="source_path",
        filter_value="dlp sensitivity",
        handler=extract_dlp_configuration,
        order=(125, 0),
    )
)

register_section(
    SectionSpec(
        path="dlp profile",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "eval",
                "feature-set",
                "file-pattern",
                "filepattern",
                "match-type",
                "pattern",
                "protocol",
                "replacemsg-group",
                "severity",
                "status",
                "transform",
                "verify",
            ),
            lists=(
                "proto",
                "sensor",
                "summary-proto",
            ),
            integers=("look-back",),
        ),
        destination=("security", "dlp_profiles"),
        inventory_order=254,
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp profile rule",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "file-pattern",
                "filepattern",
                "filter-by",
                "filter-type",
                "match-type",
                "name",
                "pattern",
                "protocol",
                "repeat",
                "severity",
                "status",
                "type",
            ),
            lists=(
                "proto",
                "sensor",
            ),
            integers=(
                "count",
                "file-size",
                "look-back",
            ),
            integer_lists=("file-type",),
        ),
        destination=("security", "dlp_profiles"),
        inventory_order=255,
        nested_fields=("children",),
        parent_fields=("name",),
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp sensor",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "eval",
                "feature-set",
                "file-pattern",
                "filepattern",
                "match-type",
                "pattern",
                "protocol",
                "replacemsg-group",
                "severity",
                "status",
                "transform",
                "verify",
            ),
            lists=(
                "proto",
                "sensor",
                "summary-proto",
            ),
            integers=("look-back",),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=256,
        filter_field="source_path",
        filter_value="dlp sensor",
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp sensor entries",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "file-pattern",
                "filepattern",
                "filter-by",
                "filter-type",
                "match-type",
                "name",
                "pattern",
                "protocol",
                "repeat",
                "severity",
                "status",
                "type",
            ),
            lists=(
                "proto",
                "sensor",
            ),
            integers=(
                "count",
                "file-size",
                "look-back",
            ),
            integer_lists=("file-type",),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=257,
        nested_fields=("children",),
        parent_fields=("name",),
        filter_field="source_path",
        filter_value="dlp sensor",
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp sensor filter",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "file-pattern",
                "filepattern",
                "filter-by",
                "filter-type",
                "match-type",
                "name",
                "pattern",
                "protocol",
                "repeat",
                "severity",
                "status",
                "type",
            ),
            lists=(
                "proto",
                "sensor",
            ),
            integers=(
                "count",
                "file-size",
                "look-back",
            ),
            integer_lists=("file-type",),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=258,
        nested_fields=("children",),
        parent_fields=("name",),
        filter_field="source_path",
        filter_value="dlp sensor",
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp dictionary",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "eval",
                "feature-set",
                "file-pattern",
                "filepattern",
                "match-type",
                "pattern",
                "protocol",
                "replacemsg-group",
                "severity",
                "status",
                "transform",
                "verify",
            ),
            lists=(
                "proto",
                "sensor",
                "summary-proto",
            ),
            integers=("look-back",),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=259,
        filter_field="source_path",
        filter_value="dlp dictionary",
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp dictionary entries",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "file-pattern",
                "filepattern",
                "filter-by",
                "filter-type",
                "match-type",
                "name",
                "pattern",
                "protocol",
                "repeat",
                "severity",
                "status",
                "type",
            ),
            lists=(
                "proto",
                "sensor",
            ),
            integers=(
                "count",
                "file-size",
                "look-back",
            ),
            integer_lists=("file-type",),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=260,
        nested_fields=("children",),
        parent_fields=("name",),
        filter_field="source_path",
        filter_value="dlp dictionary",
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp data-type",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "eval",
                "feature-set",
                "file-pattern",
                "filepattern",
                "match-type",
                "pattern",
                "protocol",
                "replacemsg-group",
                "severity",
                "status",
                "transform",
                "verify",
            ),
            lists=(
                "proto",
                "sensor",
                "summary-proto",
            ),
            integers=("look-back",),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=261,
        filter_field="source_path",
        filter_value="dlp data-type",
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp filepattern",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "eval",
                "feature-set",
                "file-pattern",
                "filepattern",
                "match-type",
                "pattern",
                "protocol",
                "replacemsg-group",
                "severity",
                "status",
                "transform",
                "verify",
            ),
            lists=(
                "proto",
                "sensor",
                "summary-proto",
            ),
            integers=("look-back",),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=262,
        filter_field="source_path",
        filter_value="dlp filepattern",
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="dlp filepattern entries",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "data-type",
                "dictionary",
                "direction",
                "file-pattern",
                "filepattern",
                "filter-by",
                "filter-type",
                "match-type",
                "name",
                "pattern",
                "protocol",
                "repeat",
                "severity",
                "status",
                "type",
            ),
            lists=(
                "file-type",
                "proto",
                "sensor",
            ),
            integers=(
                "count",
                "file-size",
                "look-back",
            ),
        ),
        destination=("security", "dlp_dependencies"),
        inventory_order=263,
        nested_fields=("children",),
        parent_fields=("name",),
        filter_field="source_path",
        filter_value="dlp filepattern",
        owner="dlp sensitivity",
    )
)

register_section(
    SectionSpec(
        path="webfilter ftgd-local-cat",
        cli_fields=(
            "desc",
            "id",
            "status",
        ),
        destination=("security", "web_filter_local_categories"),
        inventory_order=270,
        model=FGWebFilterLocalCategory,
        merge_repeated=True,
        order=(82, 0),
    )
)

register_section(
    SectionSpec(
        path="webfilter profile web",
        cli_overrides=field_shapes(
            scalars=(
                "allowlist",
                "blacklist",
                "block-invalid-url",
                "keyword-match",
                "log-search",
                "vimeo-restrict",
                "whitelist",
                "youtube-restrict",
            ),
            lists=("safe-search",),
            integers=(
                "bword-table",
                "bword-threshold",
                "content-header-list",
                "urlfilter-table",
            ),
        ),
        destination=("security", "web_filter_profiles"),
        identity=None,
        inventory_order=271,
        nested_fields=("web_settings",),
        parent_fields=("name",),
        owner="webfilter profile override",
    )
)

register_section(
    SectionSpec(
        path="webfilter search-engine",
        cli_fields=(
            "charset",
            "hostname",
            "query",
            "safesearch",
            "safesearch-str",
            "url",
        ),
        destination=("security", "web_filter_search_engines"),
        inventory_order=272,
        model=FGWebFilterSearchEngine,
        merge_repeated=True,
        order=(79, 0),
    )
)

register_section(
    SectionSpec(
        path="icap profile",
        cli_overrides=field_shapes(
            scalars=(
                "204-response",
                "204-size-limit",
                "chunk-encap",
                "comment",
                "extension-feature",
                "file-transfer-failure",
                "file-transfer-path",
                "file-transfer-server",
                "icap-block-log",
                "ocr-only",
                "preview",
                "replacemsg-group",
                "request",
                "request-failure",
                "request-path",
                "request-server",
                "respmod-default-action",
                "response",
                "response-failure",
                "response-path",
                "response-req-hdr",
                "response-server",
                "scan-progress-interval",
                "streaming-content-bypass",
            ),
            lists=(
                "file-transfer",
                "methods",
            ),
            integers=(
                "preview-data-length",
                "timeout",
            ),
        ),
        destination=("security", "icap_profiles"),
        inventory_order=273,
        handler=extract_icap_profiles,
        order=(48, 0),
    )
)

register_section(
    SectionSpec(
        path="icap profile icap-headers",
        cli_overrides=field_shapes(
            scalars=(
                "base64-encoding",
                "content",
                "name",
            ),
        ),
        destination=("security", "icap_profiles"),
        identity="id",
        inventory_order=274,
        nested_fields=("headers",),
        parent_fields=("name",),
        owner="icap profile",
    )
)

register_section(
    SectionSpec(
        path="virtual-patch profile",
        cli_fields=(
            "action",
            "comment",
            "log",
            "severity",
        ),
        destination=("security", "virtual_patch_profiles"),
        inventory_order=275,
        model=FGVirtualPatchProfile,
        merge_repeated=True,
        order=(47, 0),
    )
)

register_section(
    SectionSpec(
        path="webfilter ftgd-local-rating",
        cli_fields=(
            "comment",
            "rating",
            "status",
        ),
        destination=("security", "web_filter_local_ratings"),
        identity="url",
        inventory_order=280,
        model=FGWebFilterLocalRating,
        merge_repeated=True,
        order=(83, 0),
    )
)

register_section(
    SectionSpec(
        path="webfilter override",
        cli_fields=(
            "expires",
            "initiator",
            "ip",
            "ip6",
            "new-profile",
            "old-profile",
            "scope",
            "status",
            "user",
            "user-group",
        ),
        cli_overrides=field_shapes(
            integers=("id",),
        ),
        destination=("security", "web_filter_overrides"),
        identity="id",
        inventory_order=281,
        model=FGWebFilterOverride,
        merge_repeated=True,
        order=(84, 0),
    )
)

register_section(
    SectionSpec(
        path="dnsfilter profile",
        cli_overrides=field_shapes(
            scalars=(
                "block-action",
                "block-botnet",
                "comment",
                "log-all-domain",
                "redirect-portal",
                "redirect-portal6",
                "safe-search",
                "sdns-domain-log",
                "sdns-ftgd-err-log",
                "strip-ech",
                "youtube-restrict",
            ),
            lists=(
                "external-ip-blocklist",
                "transparent-dns-database",
            ),
        ),
        destination=("security", "dns_filter_profiles"),
        inventory_order=282,
        owner="dnsfilter profile ftgd-dns",
    )
)

register_section(
    SectionSpec(
        path="dnsfilter profile ftgd-dns filters",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
            ),
            integers=("category",),
        ),
        destination=("security", "dns_filter_profiles"),
        identity="id",
        inventory_order=283,
        nested_fields=("ftgd_filters",),
        parent_fields=("name",),
        owner="dnsfilter profile ftgd-dns",
    )
)

register_section(
    SectionSpec(
        path="application list",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "control-default-network-services",
                "deep-app-inspection",
                "default-network-services",
                "enforce-default-app-port",
                "extended-log",
                "other-application-action",
                "other-application-log",
                "replacemsg-group",
                "unknown-application-action",
                "unknown-application-log",
            ),
            lists=("options",),
        ),
        destination=("security", "application_lists"),
        inventory_order=284,
        handler=extract_application_lists,
        order=(86, 0),
    )
)

register_section(
    SectionSpec(
        path="application list entries",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "log-packet",
                "per-ip-shaper",
                "quarantine",
                "quarantine-expiry",
                "quarantine-log",
                "session-ttl",
                "shaper",
                "shaper-reverse",
                "sub-category",
            ),
            lists=(
                "behavior",
                "protocols",
                "quarantine-ita",
                "technology",
                "vendor",
            ),
            integer_lists=(
                "application",
                "category",
                "popularity",
                "risk",
            ),
        ),
        destination=("security", "application_lists"),
        identity="id",
        inventory_order=285,
        nested_fields=("entries",),
        parent_fields=("name",),
        owner="application list",
    )
)

register_section(
    SectionSpec(
        path="file-filter profile",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "extended-log",
                "feature-set",
                "log",
                "replacemsg-group",
                "scan-archive-contents",
            ),
        ),
        destination=("security", "file_filter_profiles"),
        inventory_order=286,
        handler=extract_file_filter_profiles,
        order=(87, 0),
    )
)

register_section(
    SectionSpec(
        path="file-filter profile rules",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "comment",
                "direction",
                "name",
                "password-protected",
            ),
            lists=(
                "file-type",
                "protocol",
            ),
        ),
        destination=("security", "file_filter_profiles"),
        inventory_order=287,
        nested_fields=("rules",),
        parent_fields=("name",),
        owner="file-filter profile",
    )
)

register_section(
    SectionSpec(
        path="emailfilter profile",
        cli_fields=(
            "comment",
            "external",
            "feature-set",
            "options",
            "replacemsg-group",
            "spam-bwl-table",
            "spam-bword-table",
            "spam-bword-threshold",
            "spam-filtering",
            "spam-ipbwl-table",
            "spam-iptrust-table",
            "spam-log",
            "spam-log-fortiguard-response",
            "spam-mheader-table",
        ),
        destination=("security", "email_filter_profiles"),
        inventory_order=288,
        model=FGEmailFilterProfile,
        merge_repeated=True,
        order=(88, 0),
    )
)

register_section(
    SectionSpec(
        path="voip profile",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "feature-set",
            ),
        ),
        destination=("security", "voip_profiles"),
        inventory_order=289,
        handler=extract_voip_profiles,
        order=(89, 0),
    )
)

register_section(
    SectionSpec(
        path="voip profile sip",
        cli_overrides=field_shapes(
            scalars=(
                "block-long-lines",
                "block-unk",
                "ips-rtp",
                "log-call-summary",
                "log-violations",
                "malformed-header-allow",
                "malformed-header-call-id",
                "malformed-header-contact",
                "malformed-header-content-length",
                "malformed-header-content-type",
                "malformed-header-cseq",
                "malformed-header-expires",
                "malformed-header-from",
                "malformed-header-max-forwards",
                "malformed-header-p-asserted-identity",
                "malformed-header-rack",
                "malformed-header-record-route",
                "malformed-header-route",
                "malformed-header-rseq",
                "malformed-header-sdp-a",
                "malformed-header-sdp-b",
                "malformed-header-sdp-c",
                "malformed-header-sdp-i",
                "malformed-header-sdp-k",
                "malformed-header-sdp-m",
                "malformed-header-sdp-o",
                "malformed-header-sdp-r",
                "malformed-header-sdp-s",
                "malformed-header-sdp-t",
                "malformed-header-sdp-v",
                "malformed-header-sdp-z",
                "malformed-header-to",
                "malformed-header-via",
                "malformed-request-line",
                "nat-trace",
                "open-contact-pinhole",
                "open-record-route-pinhole",
                "open-register-pinhole",
                "open-via-pinhole",
                "rtp",
                "status",
                "strict-register",
            ),
            integers=(
                "invite-rate",
                "max-dialogs",
                "max-idle-dialogs",
                "register-rate",
            ),
        ),
        destination=("security", "voip_profiles"),
        identity=None,
        inventory_order=290,
        nested_fields=("sip",),
        parent_fields=("name",),
        owner="voip profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile",
        cli_overrides=field_shapes(
            scalars=(
                "comment",
                "extended-log",
                "external",
                "replacemsg-group",
            ),
        ),
        destination=("security", "waf_profiles"),
        inventory_order=291,
        handler=extract_waf_profiles,
        order=(90, 0),
    )
)

register_section(
    SectionSpec(
        path="waf profile signature",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=292,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 10000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=293,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 10000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 20000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=294,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 20000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 30000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=295,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 30000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 40000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=296,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 40000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 50000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=297,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 50000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 60000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=298,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 60000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 70000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=299,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 70000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 80000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=300,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 80000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 90000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=301,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 90000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 100000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=302,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 100000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile signature main-class 110000000",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=303,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile signature main-class 110000000",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint content-length",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=304,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint content-length",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint header-length",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=305,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint header-length",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint hostname",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=306,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint hostname",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint line-length",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=307,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint line-length",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint malformed",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=308,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint malformed",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint max-cookie",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=309,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint max-cookie",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint max-header-line",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=310,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint max-header-line",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint max-range-segment",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=311,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint max-range-segment",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint max-url-param",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=312,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint max-url-param",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint method",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=313,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint method",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint param-length",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=314,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint param-length",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint url-param-length",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=315,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint url-param-length",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="waf profile constraint version",
        cli_overrides=field_shapes(
            scalars=(
                "action",
                "log",
                "severity",
                "status",
            ),
            lists=("disabled-signature",),
            integers=(
                "length",
                "max-length",
            ),
        ),
        destination=("security", "waf_profiles"),
        identity=None,
        inventory_order=316,
        nested_fields=("children",),
        parent_fields=("name",),
        child_filter_field="source_path",
        child_filter_value="waf profile constraint version",
        owner="waf profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile",
        cli_overrides=field_shapes(
            scalars=(
                "caname",
                "comment",
                "ech-outer-sni",
                "mapi-over-https",
                "rpc-over-http",
                "server-cert",
                "server-cert-mode",
                "ssl-anomaly-log",
                "ssl-exemption-ip-rating",
                "ssl-exemption-log",
                "ssl-handshake-log",
                "ssl-negotiation-log",
                "ssl-server-cert-log",
                "supported-alpn",
                "use-ssl-server",
            ),
            lists=("untrusted-caname",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        inventory_order=317,
        handler=extract_ssl_ssh_profiles,
        order=(91, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile ssl",
        cli_overrides=field_shapes(
            scalars=(
                "cert-validation-failure",
                "cert-validation-timeout",
                "client-certificate",
                "expired-server-cert",
                "min-allowed-ssl-version",
                "proxy-after-tcp-handshake",
                "quic",
                "revoked-server-cert",
                "sni-server-cert-check",
                "status",
                "unsupported-ssl-cipher",
                "unsupported-ssl-negotiation",
                "unsupported-ssl-version",
                "untrusted-server-cert",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity=None,
        inventory_order=318,
        nested_fields=("protocols",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile https",
        cli_overrides=field_shapes(
            scalars=(
                "cert-validation-failure",
                "cert-validation-timeout",
                "client-certificate",
                "expired-server-cert",
                "min-allowed-ssl-version",
                "proxy-after-tcp-handshake",
                "quic",
                "revoked-server-cert",
                "sni-server-cert-check",
                "status",
                "unsupported-ssl-cipher",
                "unsupported-ssl-negotiation",
                "unsupported-ssl-version",
                "untrusted-server-cert",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity=None,
        inventory_order=319,
        nested_fields=("protocols",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile ftps",
        cli_overrides=field_shapes(
            scalars=(
                "cert-validation-failure",
                "cert-validation-timeout",
                "client-certificate",
                "expired-server-cert",
                "min-allowed-ssl-version",
                "proxy-after-tcp-handshake",
                "quic",
                "revoked-server-cert",
                "sni-server-cert-check",
                "status",
                "unsupported-ssl-cipher",
                "unsupported-ssl-negotiation",
                "unsupported-ssl-version",
                "untrusted-server-cert",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity=None,
        inventory_order=320,
        nested_fields=("protocols",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile imaps",
        cli_overrides=field_shapes(
            scalars=(
                "cert-validation-failure",
                "cert-validation-timeout",
                "client-certificate",
                "expired-server-cert",
                "min-allowed-ssl-version",
                "proxy-after-tcp-handshake",
                "quic",
                "revoked-server-cert",
                "sni-server-cert-check",
                "status",
                "unsupported-ssl-cipher",
                "unsupported-ssl-negotiation",
                "unsupported-ssl-version",
                "untrusted-server-cert",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity=None,
        inventory_order=321,
        nested_fields=("protocols",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile pop3s",
        cli_overrides=field_shapes(
            scalars=(
                "cert-validation-failure",
                "cert-validation-timeout",
                "client-certificate",
                "expired-server-cert",
                "min-allowed-ssl-version",
                "proxy-after-tcp-handshake",
                "quic",
                "revoked-server-cert",
                "sni-server-cert-check",
                "status",
                "unsupported-ssl-cipher",
                "unsupported-ssl-negotiation",
                "unsupported-ssl-version",
                "untrusted-server-cert",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity=None,
        inventory_order=322,
        nested_fields=("protocols",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile smtps",
        cli_overrides=field_shapes(
            scalars=(
                "cert-validation-failure",
                "cert-validation-timeout",
                "client-certificate",
                "expired-server-cert",
                "min-allowed-ssl-version",
                "proxy-after-tcp-handshake",
                "quic",
                "revoked-server-cert",
                "sni-server-cert-check",
                "status",
                "unsupported-ssl-cipher",
                "unsupported-ssl-negotiation",
                "unsupported-ssl-version",
                "untrusted-server-cert",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity=None,
        inventory_order=323,
        nested_fields=("protocols",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile ssh",
        cli_overrides=field_shapes(
            scalars=(
                "proxy-after-tcp-handshake",
                "ssh-policy-check",
                "ssh-tun-policy-check",
                "status",
                "unsupported-version",
            ),
            lists=(
                "block",
                "inspect-all",
                "log",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity=None,
        inventory_order=324,
        nested_fields=("protocols",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile dot",
        cli_overrides=field_shapes(
            scalars=(
                "cert-validation-failure",
                "cert-validation-timeout",
                "client-certificate",
                "expired-server-cert",
                "min-allowed-ssl-version",
                "proxy-after-tcp-handshake",
                "quic",
                "revoked-server-cert",
                "sni-server-cert-check",
                "status",
                "unsupported-ssl-cipher",
                "unsupported-ssl-negotiation",
                "unsupported-ssl-version",
                "untrusted-server-cert",
            ),
            integer_lists=("ports",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity=None,
        inventory_order=325,
        nested_fields=("protocols",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)

register_section(
    SectionSpec(
        path="firewall ssl-ssh-profile ssl-exempt",
        cli_overrides=field_shapes(
            scalars=(
                "address",
                "address6",
                "regex",
                "status",
                "type",
                "wildcard-fqdn",
            ),
            integers=("fortiguard-category",),
        ),
        destination=("security", "ssl_ssh_profiles"),
        identity="id",
        inventory_order=326,
        nested_fields=("exemptions",),
        parent_fields=("name",),
        owner="firewall ssl-ssh-profile",
    )
)
