import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildCommandTextConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  decisionRequirementsToGeneric,
  extractGenericRequirements,
  matchesSelectedCategory,
} from '../adapters/normalization'
import * as paAsaApi from './migrationApi'
import { approvalSelection as paAsaApprovalSelection } from './reviewSelection'

const DEFAULT_PREPARE_OPTIONS = {
  source_scope: null,
  target_context: 'single',
  target_version: '9.20',
  target_mode: 'routed',
  interfaces: {},
  new_target_confirmed: false,
  routing_complete: false,
  permit_inter_interface: false,
  permit_intra_interface: false,
  ace_limit: 256,
}

export const paloAltoToCiscoAsaAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await paAsaApi.prepare(source, baseOptions as Parameters<typeof paAsaApi.prepare>[1], destination)
    const fields = extractGenericRequirements(decisionRequirementsToGeneric(result.requirements?.decisions), matchValues)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result)
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof paAsaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paAsaApi.approve>[1]
    const eligible = paAsaApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length && matchesSelectedCategory(i, selectedCategories)).map((i) => i.key),
    )
    if (selectedCategories !== undefined && eligible.length === 0) throw new Error('Selected categories contain no ready items')
    const { approval } = await paAsaApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await paAsaApi.build(source, options, approval, destination)
    return buildCommandTextConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.command_count,
      artifact.command_text,
      [
        { id: 'commands', label: 'Download .cfg', filename: 'asa_config.cfg', primary: true, download: (asBlob) => paAsaApi.download(source, artifact, 'commands', asBlob) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_cisco_asa.zip', download: (asBlob) => paAsaApi.download(source, artifact, 'bundle', asBlob) },
      ],
    )
  },
}
