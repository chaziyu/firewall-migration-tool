"""Explicit extraction ownership for the identity domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.identity.authentication import (
    extract_auth_policies,
    extract_authentication_rules,
    extract_authentication_schemes,
)
from fwmigrate.vendors.fortigate.extraction.identity.forticlient import (
    extract_forticlient_ems_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.fortitoken import (
    extract_fortitokens,
)
from fwmigrate.vendors.fortigate.extraction.identity.nac import (
    extract_nac_policies,
    extract_nac_settings,
)
from fwmigrate.vendors.fortigate.extraction.identity.password_policy import (
    extract_password_policies,
    extract_system_password_policies,
)
from fwmigrate.vendors.fortigate.extraction.identity.saml import extract_saml_servers
from fwmigrate.vendors.fortigate.extraction.identity.servers import (
    extract_fsso_pollings,
    extract_fsso_servers,
    extract_ldap_servers,
    extract_radius_servers,
    extract_tacacs_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.user import (
    extract_guest_users,
    extract_user_configuration,
    extract_user_settings,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="identity.authentication_rules",
        order=23,
        domain="identity",
        handler=extract_authentication_rules,
        projections=(TypedSourceSpec("authentication rule", ("identity", "authentication_rules"), inventory_order=5),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.authentication_schemes",
        order=24,
        domain="identity",
        handler=extract_authentication_schemes,
        projections=(
            TypedSourceSpec("authentication scheme", ("identity", "authentication_schemes"), inventory_order=4),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.nac_policies",
        order=26,
        domain="identity",
        handler=extract_nac_policies,
        projections=(
            TypedSourceSpec(
                "user nac-policy",
                ("identity", "nac_policies"),
                filter_field="source_path",
                filter_value="user nac-policy",
                inventory_order=51,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.nac_settings",
        order=27,
        domain="identity",
        handler=extract_nac_settings,
        projections=(
            TypedSourceSpec(
                "switch-controller nac-settings",
                ("identity", "nac_policies"),
                object_field=None,
                filter_field="source_path",
                filter_value="switch-controller nac-settings",
                inventory_order=52,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.forticlient_ems_servers",
        order=49,
        domain="identity",
        handler=extract_forticlient_ems_servers,
        projections=(
            TypedSourceSpec(
                "endpoint-control fctems",
                ("identity", "forticlient_ems_entries"),
                object_field="id",
                inventory_order=276,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.auth_policies",
        order=73,
        domain="identity",
        handler=extract_auth_policies,
        projections=(
            TypedSourceSpec(
                "firewall auth-policy", ("identity", "auth_policies"), object_field="policy_id", inventory_order=232
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.ldap_servers",
        order=92,
        domain="identity",
        handler=extract_ldap_servers,
        projections=(TypedSourceSpec("user ldap", ("identity", "ldap_servers"), inventory_order=327),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.radius_servers",
        order=93,
        domain="identity",
        handler=extract_radius_servers,
        projections=(TypedSourceSpec("user radius", ("identity", "radius_servers"), inventory_order=328),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.tacacs_servers",
        order=94,
        domain="identity",
        handler=extract_tacacs_servers,
        projections=(TypedSourceSpec("user tacacs+", ("identity", "tacacs_servers"), inventory_order=329),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.fsso_servers",
        order=95,
        domain="identity",
        handler=extract_fsso_servers,
        projections=(TypedSourceSpec("user fsso", ("identity", "fsso_servers"), inventory_order=330),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.fsso_pollings",
        order=96,
        domain="identity",
        handler=extract_fsso_pollings,
        projections=(
            TypedSourceSpec(
                "user fsso-polling", ("identity", "fsso_polling_entries"), object_field="id", inventory_order=331
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.fortitokens",
        order=97,
        domain="identity",
        handler=extract_fortitokens,
        projections=(
            TypedSourceSpec(
                "user fortitoken", ("identity", "fortitokens"), object_field="serial_number", inventory_order=332
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.user_settings",
        order=98,
        domain="identity",
        handler=extract_user_settings,
        projections=(
            TypedSourceSpec("user setting", ("identity", "user_settings"), object_field=None, inventory_order=333),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.password_policies",
        order=99,
        domain="identity",
        handler=extract_password_policies,
        projections=(TypedSourceSpec("user password-policy", ("identity", "password_policies"), inventory_order=334),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.system_password_policies",
        order=100,
        domain="identity",
        handler=extract_system_password_policies,
        projections=(
            TypedSourceSpec(
                "system password-policy",
                ("identity", "system_password_policies"),
                object_field=None,
                inventory_order=335,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.guest_users",
        order=112,
        domain="identity",
        handler=extract_guest_users,
        projections=(
            TypedSourceSpec("user guest", ("identity", "guest_users"), object_field="id", inventory_order=360),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.saml_servers",
        order=124,
        domain="identity",
        handler=extract_saml_servers,
        projections=(TypedSourceSpec("user saml", ("identity", "saml_servers"), inventory_order=378),),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="identity.user_configuration",
        order=132,
        domain="identity",
        handler=extract_user_configuration,
        projections=(
            TypedSourceSpec("user local", ("identity", "local_users"), inventory_order=162),
            TypedSourceSpec("user group", ("identity", "user_groups"), inventory_order=163),
            TypedSourceSpec("user adgrp", ("identity", "fsso_groups"), inventory_order=164),
            TypedSourceSpec(
                "user group match",
                ("identity", "user_groups"),
                nested_fields=("matches",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=165,
            ),
            TypedSourceSpec(
                "user group guest",
                ("identity", "user_groups"),
                nested_fields=("guests",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=166,
            ),
        ),
    ),
)
