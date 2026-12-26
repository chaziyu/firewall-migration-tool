import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildFileBundleConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  extractGenericRequirements,
  matchesSelectedCategory,
} from '../adapters/normalization'
import * as paFtdApi from './migrationApi'
import { approvalSelection as paFtdApprovalSelection } from './reviewSelection'

const DEFAULT_PREPARE_OPTIONS = {
  source_scope: '',
  target_mode: 'new',
  manager_target: '',
  domain_id: '',
  domain_name: '',
  fmc_api_version: '7.7.0',
  policy_name: '',
  target_device_id: '',
  target_device_name: '',
}

export const paloAltoToCiscoFtdAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await paFtdApi.prepare(source, baseOptions as Parameters<typeof paFtdApi.prepare>[1], destination)
    const fields = extractGenericRequirements(result.requirements, matchValues)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result)
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof paFtdApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paFtdApi.approve>[1]
    const eligible = paFtdApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length && matchesSelectedCategory(i, selectedCategories)).map((i) => i.key),
    )
    if (selectedCategories !== undefined && eligible.length === 0) throw new Error('Selected categories contain no ready items')
    const { approval } = await paFtdApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await paFtdApi.build(source, options, approval, destination)
    return buildFileBundleConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.files,
      [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_cisco_ftd.zip', primary: true, download: (asBlob) => paFtdApi.download(source, artifact, 'bundle', asBlob) },
      ],
      artifact,
    )
  },
}
