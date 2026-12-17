"""Junos predefined application and application-set names."""

PREDEFINED_APPLICATIONS = frozenset({
    "junos-any", "junos-ah", "junos-bootp", "junos-dhcp", "junos-dns-tcp",
    "junos-dns-udp", "junos-esp", "junos-ftp", "junos-gre", "junos-http",
    "junos-https", "junos-icmp-all", "junos-icmp-ping", "junos-ike",
    "junos-ike-nat", "junos-ldap", "junos-ms-rpc", "junos-nfs", "junos-ntp",
    "junos-radius", "junos-rsh", "junos-smb", "junos-smtp", "junos-snmp",
    "junos-ssh", "junos-sun-rpc", "junos-syslog", "junos-telnet", "junos-tftp",
    "junos-whois", "junos-ms-sql", "junos-netbios-session", "junos-smb-session",
    "junos-sqlnet-v2", "junos-mail", "junos-dhcp-client",
})

PREDEFINED_APPLICATION_SETS = frozenset({
    "junos-h323-suite",
})

# This allowlist is a partial reporting aid, not a device-independent catalog.
# Junos exposes defaults through `show groups junos-defaults`, and catalog
# membership can vary by software release and platform.
APPLICATION_CATALOG_METADATA = {
    "version_scope": "identity references from selected Juniper documentation; source release not asserted",
    "provenance": (
        "https://www.juniper.net/documentation/us/en/software/junos/security-policies/"
        "topics/topic-map/policy-predefined-applications.html"
    ),
    "complete": False,
    "definition_semantics": "unknown unless provided by version-matched device evidence",
}

# These are identity-only entries. The cited references establish the names in
# Juniper examples or predefined-app tables, but do not provide a complete,
# platform-matched application signature catalog.
VERIFIED_APPLICATION_IDENTITIES = {
    "junos-mail": {
        "reference": "https://www.juniper.net/documentation/us/en/software/junos/security-policies/topics/topic-map/security-policy-configuration.html",
        "evidence": "documented security policy application identity",
        "semantics": "identity-only",
    },
    "junos-dhcp-client": {
        "reference": "https://www.juniper.net/documentation/us/en/software/nce/do-srx-ur/DO_SRX_UR.pdf#page=48",
        "evidence": "SRX predefined application list",
        "semantics": "identity-only",
    },
    "junos-ms-sql": {
        "reference": "https://www.juniper.net/documentation/us/en/software/junos/security-policies/security-policies.pdf#page=80",
        "evidence": "predefined Microsoft application table",
        "semantics": "identity-only",
    },
    "junos-netbios-session": {
        "reference": "https://www.juniper.net/documentation/us/en/software/junos/cli/cli.pdf#page=149",
        "evidence": "Junos default application example",
        "semantics": "identity-only",
    },
    "junos-smb-session": {
        "reference": "https://www.juniper.net/documentation/us/en/software/junos/cli/cli.pdf#page=149",
        "evidence": "Junos default application example",
        "semantics": "identity-only",
    },
    "junos-sqlnet-v2": {
        "reference": "https://www.juniper.net/documentation/us/en/software/junos/alg/topics/topic-map/security-sqlnet-alg.html",
        "evidence": "SQLNET ALG application example",
        "semantics": "identity-only",
    },
}

# This identifier is documented for IDP service-object selection on a specific
# guide/platform family. It is deliberately excluded from policy applications.
PREDEFINED_IDP_SERVICE_IDENTITIES = {
    "junos-tcp-any": {
        "reference": "https://www.juniper.net/documentation/us/en/software/ccfips23.4/cc-nfx/topics/concept/signature-based-ips-policies.html",
        "evidence": "IDP TCP service object; not a security-policy application definition",
        "platform_scope": "NFX guide; SRX applicability unverified",
    },
}

UNVERIFIED_APPLICATION_EXAMPLES = (
    "junos-ms-sql",
    "junos-rdp",
    "junos-netbios-session",
    "junos-sqlnet-v2",
    "junos-smb-session",
    "junos-tcp-any",
)
