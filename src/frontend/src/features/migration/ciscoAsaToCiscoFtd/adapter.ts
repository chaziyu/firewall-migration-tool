import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildFileBundleConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  extractGenericRequirements,
  matchesSelectedCategory,
} from '../adapters/normalization'
import * as asaFtdApi from './migrationApi'
import { approvalSelection as asaFtdApprovalSelection } from './reviewSelection'

const DEFAULT_PREPARE_OPTIONS = {
  source_context: '',
  target_mode: 'new',
  manager_target: '',
  domain_id: '',
  domain_name: '',
  fmc_api_version: '7.7.0',
  policy_name: '',
  nat_policy_name: '',
  target_device_id: '',
  target_device_name: '',
}

export const ciscoAsaToCiscoFtdAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await asaFtdApi.prepare(source, baseOptions as Parameters<typeof asaFtdApi.prepare>[1], destination)
    const fields = extractGenericRequirements(result.requirements, matchValues)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result)
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof asaFtdApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof asaFtdApi.approve>[1]
    const eligible = asaFtdApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length && matchesSelectedCategory(i, selectedCategories)).map((i) => i.key),
    )
    if (selectedCategories !== undefined && eligible.length === 0) throw new Error('Selected categories contain no ready items')
    const { approval } = await asaFtdApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await asaFtdApi.build(source, options, approval, destination)
    return buildFileBundleConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.files,
      [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_cisco_asa_to_cisco_ftd.zip', primary: true, download: (asBlob) => asaFtdApi.download(source, artifact, 'bundle', asBlob) },
      ],
      artifact,
    )
  },
}
