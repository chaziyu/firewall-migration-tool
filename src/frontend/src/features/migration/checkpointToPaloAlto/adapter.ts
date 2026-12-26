import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildCommandTextConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  extractGenericRequirements,
  matchesSelectedCategory,
} from '../adapters/normalization'
import * as cpPaApi from './migrationApi'
import { approvalSelection as cpPaApprovalSelection } from './reviewSelection'

const DEFAULT_PREPARE_OPTIONS = {
  source_domain: '',
  policy_package: '',
  access_layer: '',
  source_gateway: '',
  gaia_gateway: '',
  target_vsys: 'vsys1',
  virtual_router: 'default',
  target_version: '11.1',
  interface_mapping: {},
  zone_mapping: {},
}

export const checkpointToPaloAltoAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await cpPaApi.prepare(source, baseOptions as Parameters<typeof cpPaApi.prepare>[1], destination)
    const fields = extractGenericRequirements(result.requirements, matchValues)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result)
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof cpPaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof cpPaApi.approve>[1]
    const eligible = cpPaApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length && matchesSelectedCategory(i, selectedCategories)).map((i) => i.key),
    )
    if (selectedCategories !== undefined && eligible.length === 0) throw new Error('Selected categories contain no ready items')
    const { approval } = await cpPaApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await cpPaApi.build(source, options, approval, destination)
    return buildCommandTextConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.command_count,
      artifact.command_text,
      [
        { id: 'commands', label: 'Download .set', filename: 'palo_alto_config.set', primary: true, download: (asBlob) => cpPaApi.download(source, artifact, 'commands', asBlob) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_checkpoint_to_palo_alto.zip', download: (asBlob) => cpPaApi.download(source, artifact, 'bundle', asBlob) },
      ],
      artifact,
    )
  },
}
