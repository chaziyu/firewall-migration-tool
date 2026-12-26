"""Offline Check Point to palo_alto preparation and generation."""
from ... import checkpoint_offline
from ..models import CPPANFinding
from ..options import CPPANMigrationOptions
from ..planner import CheckPointToPaloAltoPlanner
from ..rendering.panos import PANSetRenderer

PAIR = {"pair_id": "checkpoint_to_palo_alto", "source_vendor": "checkpoint", "target_vendor": "palo_alto"}


def prepare_design(analysis, options, source_digest, *, planning_scope="full"):
    return checkpoint_offline.prepare(analysis, options, source_digest, planning_scope=planning_scope,
        options_type=CPPANMigrationOptions, planner=CheckPointToPaloAltoPlanner, finding_type=CPPANFinding, renderer=PANSetRenderer, pair=PAIR)


def generate_design(prepared, source_digest, draft_digest, selected_groups):
    return checkpoint_offline.generate(prepared, source_digest, draft_digest, selected_groups,
        renderer=PANSetRenderer, pair=PAIR, coverage=checkpoint_offline.build_coverage, inventory=prepared.get("_inventory", ()))


def generate_all_ready(prepared, source_digest):
    return checkpoint_offline.generate_all(prepared, source_digest, generate_design=generate_design, renderer=PANSetRenderer, pair=PAIR, coverage=checkpoint_offline.build_coverage)


def verify_export_artifact(artifact):
    return checkpoint_offline.verify(artifact, pair=PAIR)


def write_files(artifact, output):
    checkpoint_offline.write(artifact, output, pair=PAIR, filename="palo_alto_config.set")
