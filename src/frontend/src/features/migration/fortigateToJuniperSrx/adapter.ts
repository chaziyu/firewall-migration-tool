import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildCommandTextConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  extractGenericRequirements,
  matchesSelectedCategory,
} from '../adapters/normalization'
import * as fgSrxApi from './migrationApi'
import { expandSelection as expandFgSrxSelection, isReviewable as isFgSrxReviewable } from './reviewSelection'

const DEFAULT_PREPARE_OPTIONS = {
  source_vdom: '',
  target_context: '',
  target_version: '',
  target_mode: '',
  routing_table: '',
  timezone: '',
  interfaces: {},
  zones: {},
}

export const fortigateToJuniperSrxAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await fgSrxApi.prepare(source, baseOptions as Parameters<typeof fgSrxApi.prepare>[1], destination)
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, items, result, {
      isReady: (item) => isFgSrxReviewable(item as Parameters<typeof isFgSrxReviewable>[0]),
    })
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof fgSrxApi.prepare>>
    const options = buildOptionsFromValues((review.options ?? {}) as unknown as Record<string, unknown>, matchValues) as Parameters<typeof fgSrxApi.approve>[1]
    const items = review.report.items ?? []
    const eligible = expandFgSrxSelection(items, items.filter((i) => isFgSrxReviewable(i) && matchesSelectedCategory(i, selectedCategories)).map((i) => i.key))
    if (selectedCategories !== undefined && eligible.length === 0) throw new Error('Selected categories contain no ready items')
    const { approval } = await fgSrxApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await fgSrxApi.build(source, options, approval, destination)
    const preview = await fgSrxApi.commandPreview(artifact)
    return buildCommandTextConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.command_count,
      preview.text,
      [
        { id: 'commands', label: 'Download .set', filename: 'srx_config.set', primary: true, download: (asBlob) => fgSrxApi.download(source, artifact, 'commands', asBlob) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_juniper_srx.zip', download: (asBlob) => fgSrxApi.download(source, artifact, 'bundle', asBlob) },
      ],
    )
  },
}
