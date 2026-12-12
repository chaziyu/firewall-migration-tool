"""Junos predefined application and application-set names."""

PREDEFINED_APPLICATIONS = frozenset({
    "junos-any", "junos-ah", "junos-bootp", "junos-dhcp", "junos-dns-tcp",
    "junos-dns-udp", "junos-esp", "junos-ftp", "junos-gre", "junos-http",
    "junos-https", "junos-icmp-all", "junos-icmp-ping", "junos-ike",
    "junos-ike-nat", "junos-ldap", "junos-ms-rpc", "junos-nfs", "junos-ntp",
    "junos-radius", "junos-rsh", "junos-smb", "junos-smtp", "junos-snmp",
    "junos-ssh", "junos-sun-rpc", "junos-syslog", "junos-telnet", "junos-tftp",
    "junos-whois",
})

PREDEFINED_APPLICATION_SETS = frozenset({
    "junos-h323-suite",
})

# This allowlist is a partial reporting aid, not a device-independent catalog.
# Junos exposes defaults through `show groups junos-defaults`, and catalog
# membership can vary by software release and platform.
APPLICATION_CATALOG_METADATA = {
    "version_scope": "unversioned selected Juniper documentation",
    "provenance": (
        "https://www.juniper.net/documentation/us/en/software/junos/security-policies/"
        "topics/topic-map/policy-predefined-applications.html"
    ),
    "complete": False,
}

UNVERIFIED_APPLICATION_EXAMPLES = (
    "junos-ms-sql",
    "junos-rdp",
    "junos-netbios-session",
    "junos-sqlnet-v2",
    "junos-dhcp-client",
    "junos-mail",
    "junos-smb-session",
    "junos-tcp-any",
)
