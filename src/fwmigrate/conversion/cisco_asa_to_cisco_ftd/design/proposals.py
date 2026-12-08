"""Proposals for a fresh FMC Access Control Policy, NAT policy, and ASA context."""

from dataclasses import replace

from ..planning.source_scope import available_contexts, source_scopes


def propose_new_target(config, options):
    contexts = available_contexts(config)
    scopes = source_scopes(config)
    if contexts:
        selected = options.source_context
    else:
        selected = options.source_context or (scopes[0] if len(scopes) == 1 else "single")

    proposed = replace(
        options,
        source_context=selected,
        fmc_api_version=options.fmc_api_version or "7.7.0",
    )
    if proposed.target_mode == "new":
        suffix = selected.replace(":", "_") if selected and selected != "single" else "Migrated"
        default_acp = f"ASA_{suffix}_ACP" if suffix != "Migrated" else "ASA_Migrated_ACP"
        default_nat = f"ASA_{suffix}_NAT" if suffix != "Migrated" else "ASA_Migrated_NAT"
        return replace(
            proposed,
            policy_name=options.policy_name or default_acp,
            nat_policy_name=options.nat_policy_name or default_nat,
        )
    return proposed
