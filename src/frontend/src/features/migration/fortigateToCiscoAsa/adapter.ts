import type { MigrationAdapter } from '../adapters/contracts'
import { buildFortigateTargetOptions, fortigateTargetFields } from '../adapters/fortigateTargetOptions'
import {
  buildCommandTextConversionResult,
  buildStandardPreparedState,
  expandGenericDispositionSelection,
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
    const baseOptions = buildFortigateTargetOptions('asa', DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await fgAsaApi.prepare(source, baseOptions as Parameters<typeof fgAsaApi.prepare>[1], destination)
    const fields = fortigateTargetFields('asa', result.requirements, matchValues, (result.options ?? baseOptions) as unknown as Record<string, unknown>, result.report.proposals)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result)
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof fgAsaApi.prepare>>
    // Use the normalized options signed into the prepared draft.
    const options = (review.options ?? buildFortigateTargetOptions('asa', DEFAULT_PREPARE_OPTIONS, matchValues)) as Parameters<typeof fgAsaApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [], selectedCategories)
    if (!eligible.length) throw new Error('No dependency-complete exportable items. Resolve inputs or review exclusions.')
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
