"""Offline Check Point to fortigate preparation and generation."""
from ... import checkpoint_offline
from ..models import CPFGFinding
from ..options import CPFGMigrationOptions
from ..planner import CheckPointToFortiGatePlanner
from ..rendering.fortigate import FGCLIRenderer

PAIR = {"pair_id": "checkpoint_to_fortigate", "source_vendor": "checkpoint", "target_vendor": "fortigate"}


def prepare_design(analysis, options, source_digest, *, planning_scope="full"):
    return checkpoint_offline.prepare(analysis, options, source_digest, planning_scope=planning_scope,
        options_type=CPFGMigrationOptions, planner=CheckPointToFortiGatePlanner, finding_type=CPFGFinding, renderer=FGCLIRenderer, pair=PAIR)


def generate_design(prepared, source_digest, draft_digest, selected_groups):
    return checkpoint_offline.generate(prepared, source_digest, draft_digest, selected_groups,
        renderer=FGCLIRenderer, pair=PAIR, coverage=checkpoint_offline.build_coverage, inventory=prepared.get("_inventory", ()))


def generate_all_ready(prepared, source_digest):
    return checkpoint_offline.generate_all(prepared, source_digest, generate_design=generate_design, renderer=FGCLIRenderer, pair=PAIR, coverage=checkpoint_offline.build_coverage)


def verify_export_artifact(artifact):
    return checkpoint_offline.verify(artifact, pair=PAIR)


def write_files(artifact, output):
    checkpoint_offline.write(artifact, output, pair=PAIR, filename="fortigate_config.conf")
