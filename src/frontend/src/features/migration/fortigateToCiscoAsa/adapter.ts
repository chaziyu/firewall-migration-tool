import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildCommandTextConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  expandGenericDispositionSelection,
  extractGenericRequirements,
} from '../adapters/normalization'
import * as fgAsaApi from './migrationApi'

const DEFAULT_PREPARE_OPTIONS = {
  source_vdom: '',
  target_context: '',
  target_version: '',
  target_mode: '',
  interfaces: {},
  source_timezone: '',
  target_timezone: '',
  nat_evidence: {},
}

export const fortigateToCiscoAsaAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await fgAsaApi.prepare(source, baseOptions as Parameters<typeof fgAsaApi.prepare>[1], destination)
    const fields = extractGenericRequirements(result.requirements, matchValues)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result)
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof fgAsaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof fgAsaApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [], selectedCategories)
    const { approval } = await fgAsaApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await fgAsaApi.build(source, options, approval, destination)
    const preview = await fgAsaApi.commandPreview(artifact)
    return buildCommandTextConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.command_count,
      preview.text,
      [
        { id: 'commands', label: 'Download .cfg', filename: 'asa_config.cfg', primary: true, download: (asBlob) => fgAsaApi.download(source, artifact, 'commands', asBlob) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_cisco_asa.zip', download: (asBlob) => fgAsaApi.download(source, artifact, 'bundle', asBlob) },
      ],
    )
  },
}
