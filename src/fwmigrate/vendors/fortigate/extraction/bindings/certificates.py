"""Explicit extraction ownership for the certificates domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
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

BINDINGS = (
    ExtractionBinding(
        binding_id="certificates.kmip_servers",
        order=30,
        domain="certificates",
        handler=extract_kmip_servers,
        projections=(
            TypedSourceSpec("vpn kmip-server", ("certificates", "kmip_servers"), inventory_order=57),
            TypedSourceSpec(
                "vpn kmip-server server-list",
                ("certificates", "kmip_servers"),
                nested_fields=("server_list",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=58,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="certificates.keytabs",
        order=31,
        domain="certificates",
        handler=extract_keytabs,
        projections=(TypedSourceSpec("user krb-keytab", ("certificates", "kerberos_keytabs"), inventory_order=59),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="certificates.ssh_configuration",
        order=50,
        domain="certificates",
        handler=extract_ssh_configuration,
        projections=(
            TypedSourceSpec(
                "firewall ssh setting", ("certificates", "ssh_settings"), object_field=None, inventory_order=277
            ),
            TypedSourceSpec("firewall ssh local-ca", ("certificates", "ssh_local_cas"), inventory_order=278),
            TypedSourceSpec("firewall ssh local-key", ("certificates", "ssh_local_keys"), inventory_order=279),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="certificates.certificates",
        order=119,
        domain="certificates",
        handler=extract_certificates,
        projections=(
            TypedSourceSpec(
                "vpn certificate local",
                ("certificates", "certificates"),
                filter_field="store",
                filter_value="local",
                inventory_order=365,
            ),
            TypedSourceSpec(
                "vpn certificate ca",
                ("certificates", "certificates"),
                filter_field="store",
                filter_value="ca",
                inventory_order=366,
            ),
            TypedSourceSpec(
                "vpn certificate remote",
                ("certificates", "certificates"),
                filter_field="store",
                filter_value="remote",
                inventory_order=367,
            ),
            TypedSourceSpec(
                "certificate local",
                ("certificates", "certificates"),
                filter_field="store",
                filter_value="local",
                inventory_order=368,
            ),
            TypedSourceSpec(
                "certificate ca",
                ("certificates", "certificates"),
                filter_field="store",
                filter_value="ca",
                inventory_order=369,
            ),
            TypedSourceSpec(
                "certificate remote",
                ("certificates", "certificates"),
                filter_field="store",
                filter_value="remote",
                inventory_order=370,
            ),
        ),
        invocations=(("local",), ("ca",), ("remote",)),
        extended=True,
    ),
)
