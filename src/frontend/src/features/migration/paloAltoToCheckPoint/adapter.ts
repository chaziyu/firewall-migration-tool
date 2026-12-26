import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildFileBundleConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  extractGenericRequirements,
  matchesSelectedCategory,
} from '../adapters/normalization'
import * as paCpApi from './migrationApi'
import { approvalSelection as paCpApprovalSelection } from './reviewSelection'

const DEFAULT_PREPARE_OPTIONS = {
  source_scope: '',
  target_mode: 'new',
  management_target: '',
  management_domain: '',
  management_api_version: '1.8.1',
  gaia_target: '',
  policy_package: '',
  access_layer: '',
  install_on: [],
  insertion_anchor: '',
  insertion_relation: '',
  target_cleanup_action: '',
}

export const paloAltoToCheckPointAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await paCpApi.prepare(source, baseOptions as Parameters<typeof paCpApi.prepare>[1], destination)
    const fields = extractGenericRequirements(result.requirements.map((requirement) => ({ ...requirement, key: requirement.key.replace(/^checkpoint:/, '') })), matchValues)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result)
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof paCpApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paCpApi.approve>[1]
    const eligible = paCpApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length && matchesSelectedCategory(i, selectedCategories)).map((i) => i.key),
    )
    if (selectedCategories !== undefined && eligible.length === 0) throw new Error('Selected categories contain no ready items')
    const { approval } = await paCpApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await paCpApi.build(source, options, approval, destination)
    return buildFileBundleConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.files,
      [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_checkpoint.zip', primary: true, download: (asBlob) => paCpApi.download(source, artifact, 'bundle', asBlob) },
      ],
      artifact,
    )
  },
}
