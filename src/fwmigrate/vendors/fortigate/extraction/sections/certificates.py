"""FortiGate certificates section declarations."""

from fwmigrate.vendors.fortigate.extraction.certificates.certificate import (
    extract_certificates,
)
from fwmigrate.vendors.fortigate.extraction.certificates.keytab import extract_keytabs
from fwmigrate.vendors.fortigate.extraction.certificates.kmip import (
    extract_kmip_servers,
)
from fwmigrate.vendors.fortigate.extraction.certificates.ssh import (
    extract_ssh_configuration,
)

from ..schema import SectionSpec, field_shapes, register_section

register_section(
    SectionSpec(
        path="vpn kmip-server",
        cli_overrides=field_shapes(
            scalars=(
                "interface",
                "interface-select-method",
                "server-identity-check",
                "source-ip",
                "ssl-min-proto-version",
                "username",
            ),
            integers=("source-port",),
        ),
        destination=("certificates", "kmip_servers"),
        inventory_order=57,
        handler=extract_kmip_servers,
        order=(30, 0),
    )
)

register_section(
    SectionSpec(
        path="vpn kmip-server server-list",
        cli_overrides=field_shapes(
            scalars=(
                "cert",
                "server",
                "status",
            ),
            integers=("port",),
        ),
        destination=("certificates", "kmip_servers"),
        identity="id",
        inventory_order=58,
        nested_fields=("server_list",),
        parent_fields=("name",),
        owner="vpn kmip-server",
    )
)

register_section(
    SectionSpec(
        path="user krb-keytab",
        cli_overrides=field_shapes(
            scalars=(
                "pac-data",
                "principal",
            ),
            lists=("ldap-server",),
        ),
        destination=("certificates", "kerberos_keytabs"),
        inventory_order=59,
        handler=extract_keytabs,
        order=(31, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall ssh setting",
        cli_overrides=field_shapes(
            scalars=(
                "caname",
                "host-trusted-checking",
                "hostkey-dsa1024",
                "hostkey-ecdsa256",
                "hostkey-ecdsa384",
                "hostkey-ecdsa521",
                "hostkey-ed25519",
                "hostkey-rsa2048",
                "untrusted-caname",
            ),
        ),
        destination=("certificates", "ssh_settings"),
        identity=None,
        inventory_order=277,
        handler=extract_ssh_configuration,
        order=(50, 0),
    )
)

register_section(
    SectionSpec(
        path="firewall ssh local-ca",
        cli_overrides=field_shapes(
            scalars=("source",),
        ),
        destination=("certificates", "ssh_local_cas"),
        inventory_order=278,
        owner="firewall ssh setting",
    )
)

register_section(
    SectionSpec(
        path="firewall ssh local-key",
        cli_overrides=field_shapes(
            scalars=("source",),
        ),
        destination=("certificates", "ssh_local_keys"),
        inventory_order=279,
        owner="firewall ssh setting",
    )
)

register_section(
    SectionSpec(
        path="vpn certificate local",
        cli_overrides=field_shapes(
            scalars=(
                "acme-ca-url",
                "acme-domain",
                "acme-email",
                "ca-identifier",
                "certificate",
                "comments",
                "enroll-protocol",
                "range",
                "scep-url",
                "source",
                "source-ip",
            ),
        ),
        destination=("certificates", "certificates"),
        inventory_order=365,
        filter_field="store",
        filter_value="local",
        handler=extract_certificates,
        order=(119, 0),
        invocations=(("local",), ("ca",), ("remote",)),
    )
)

register_section(
    SectionSpec(
        path="vpn certificate ca",
        cli_overrides=field_shapes(
            scalars=(
                "acme-ca-url",
                "acme-domain",
                "acme-email",
                "ca-identifier",
                "certificate",
                "comments",
                "enroll-protocol",
                "range",
                "scep-url",
                "source",
                "source-ip",
            ),
        ),
        destination=("certificates", "certificates"),
        inventory_order=366,
        filter_field="store",
        filter_value="ca",
        owner="vpn certificate local",
    )
)

register_section(
    SectionSpec(
        path="vpn certificate remote",
        cli_overrides=field_shapes(
            scalars=(
                "acme-ca-url",
                "acme-domain",
                "acme-email",
                "ca-identifier",
                "certificate",
                "comments",
                "enroll-protocol",
                "range",
                "scep-url",
                "source",
                "source-ip",
            ),
        ),
        destination=("certificates", "certificates"),
        inventory_order=367,
        filter_field="store",
        filter_value="remote",
        owner="vpn certificate local",
    )
)

register_section(
    SectionSpec(
        path="certificate local",
        cli_overrides=field_shapes(
            scalars=(
                "acme-ca-url",
                "acme-domain",
                "acme-email",
                "ca-identifier",
                "certificate",
                "comments",
                "enroll-protocol",
                "range",
                "scep-url",
                "source",
                "source-ip",
            ),
        ),
        destination=("certificates", "certificates"),
        inventory_order=368,
        filter_field="store",
        filter_value="local",
        owner="vpn certificate local",
    )
)

register_section(
    SectionSpec(
        path="certificate ca",
        cli_overrides=field_shapes(
            scalars=(
                "acme-ca-url",
                "acme-domain",
                "acme-email",
                "ca-identifier",
                "certificate",
                "comments",
                "enroll-protocol",
                "range",
                "scep-url",
                "source",
                "source-ip",
            ),
        ),
        destination=("certificates", "certificates"),
        inventory_order=369,
        filter_field="store",
        filter_value="ca",
        owner="vpn certificate local",
    )
)

register_section(
    SectionSpec(
        path="certificate remote",
        cli_overrides=field_shapes(
            scalars=(
                "acme-ca-url",
                "acme-domain",
                "acme-email",
                "ca-identifier",
                "certificate",
                "comments",
                "enroll-protocol",
                "range",
                "scep-url",
                "source",
                "source-ip",
            ),
        ),
        destination=("certificates", "certificates"),
        inventory_order=370,
        filter_field="store",
        filter_value="remote",
        owner="vpn certificate local",
    )
)
