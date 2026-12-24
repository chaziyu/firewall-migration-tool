"""Decision requirements for Cisco ASA to Cisco FTD target mapping."""

from .models import ASAFtdMigrationDecision
from .planning.source_scope import available_contexts, source_scopes


def build_mapping_requirements(config, options):
    contexts = available_contexts(config)
    scopes = contexts if contexts else source_scopes(config)
    return (
        ASAFtdMigrationDecision(
            key="source_context",
            source_scope=options.source_context,
            source_kind="source_context",
            source_name=options.source_context or "",
            target_field="source_context",
            label="Source Cisco ASA Context",
            value=options.source_context if contexts else (options.source_context or "single"),
            choices=scopes,
        ),
        ASAFtdMigrationDecision(
            key="target_mode",
            source_scope=options.source_context,
            source_kind="target_mode",
            source_name=options.target_mode,
            target_field="target_mode",
            label="Target FMC Mode",
            value=options.target_mode,
            choices=("new", "existing"),
        ),
        ASAFtdMigrationDecision(
            key="domain_id",
            source_scope=options.source_context,
            source_kind="domain_id",
            source_name=options.domain_id or "",
            target_field="domain_id",
            label="Target FMC Domain UUID",
            value=options.domain_id,
        ),
        ASAFtdMigrationDecision(
            key="domain_name",
            source_scope=options.source_context,
            source_kind="domain_name",
            source_name=options.domain_name or "",
            target_field="domain_name",
            label="Target FMC Domain Name (optional)",
            value=options.domain_name,
        ),
        ASAFtdMigrationDecision(
            key="policy_name",
            source_scope=options.source_context,
            source_kind="policy_name",
            source_name=options.policy_name or "",
            target_field="policy_name",
            label="Target Access Control Policy Name",
            value=options.policy_name,
        ),
        ASAFtdMigrationDecision(
            key="nat_policy_name",
            source_scope=options.source_context,
            source_kind="nat_policy_name",
            source_name=options.nat_policy_name or "",
            target_field="nat_policy_name",
            label="Target FTD NAT Policy Name",
            value=options.nat_policy_name,
        ),
        ASAFtdMigrationDecision(
            key="manager_target",
            source_scope=options.source_context,
            source_kind="manager_target",
            source_name=options.manager_target or "",
            target_field="manager_target",
            label="Target FMC Hostname or IP",
            value=options.manager_target,
        ),
        ASAFtdMigrationDecision(
            key="fmc_api_version",
            source_scope=options.source_context,
            source_kind="fmc_api_version",
            source_name=options.fmc_api_version or "7.7.0",
            target_field="fmc_api_version",
            label="FMC REST API Version",
            value=options.fmc_api_version or "7.7.0",
            choices=("7.7.0",),
        ),
    )
