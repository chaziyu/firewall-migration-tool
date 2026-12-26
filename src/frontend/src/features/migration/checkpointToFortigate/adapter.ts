import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildCommandTextConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  extractGenericRequirements,
  matchesSelectedCategory,
} from '../adapters/normalization'
import * as cpFgApi from './migrationApi'
import { approvalSelection as cpFgApprovalSelection } from './reviewSelection'

const DEFAULT_PREPARE_OPTIONS = {
  source_domain: '',
  policy_package: '',
  access_layer: '',
  source_gateway: '',
  gaia_gateway: '',
  target_vdom: 'root',
  target_version: '7.4.6',
  interface_mapping: {},
  zone_mapping: {},
}

export const checkpointToFortigateAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await cpFgApi.prepare(source, baseOptions as Parameters<typeof cpFgApi.prepare>[1], destination)
    const fields = extractGenericRequirements(result.requirements, matchValues)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result, {
      isReady: (item) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(item.render_disposition ?? '') && !(item.blockers?.length ?? 0),
    })
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof cpFgApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof cpFgApi.approve>[1]
    const eligible = cpFgApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length && matchesSelectedCategory(i, selectedCategories)).map((i) => i.key),
    )
    if (selectedCategories !== undefined && eligible.length === 0) throw new Error('Selected categories contain no ready items')
    const { approval } = await cpFgApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await cpFgApi.build(source, options, approval, destination)
    return buildCommandTextConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.command_count,
      artifact.command_text,
      [
        { id: 'commands', label: 'Download .conf', filename: 'fortigate_config.conf', primary: true, download: (asBlob) => cpFgApi.download(source, artifact, 'commands', asBlob) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_checkpoint_to_fortigate.zip', download: (asBlob) => cpFgApi.download(source, artifact, 'bundle', asBlob) },
      ],
      artifact,
    )
  },
}
