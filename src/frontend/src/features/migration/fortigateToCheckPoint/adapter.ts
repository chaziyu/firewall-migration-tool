import type { MigrationAdapter } from '../adapters/contracts'
import { buildFortigateTargetOptions, fortigateTargetFields } from '../adapters/fortigateTargetOptions'
import {
  buildCommandTextConversionResult,
  buildStandardPreparedState,
  expandGenericDispositionSelection,
} from '../adapters/normalization'
import * as fgCpApi from './migrationApi'

const DEFAULT_PREPARE_OPTIONS = {
  target_mode: 'new',
  source_vdom: '',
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

export const fortigateToCheckPointAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildFortigateTargetOptions('checkpoint', DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await fgCpApi.prepare(source, baseOptions as Parameters<typeof fgCpApi.prepare>[1], destination)
    const fields = fortigateTargetFields('checkpoint', result.requirements, matchValues, (result.options ?? baseOptions) as unknown as Record<string, unknown>)
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, result.report.items ?? [], result, {
      isReady: (item) => ['CREATE', 'REUSE'].includes(item.render_disposition ?? '') && !item.blockers?.length && !item.blocking_reasons?.length,
    })
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof fgCpApi.prepare>>
    // Use the normalized options signed into the prepared draft.
    const options = (review.options ?? buildFortigateTargetOptions('checkpoint', DEFAULT_PREPARE_OPTIONS, matchValues)) as Parameters<typeof fgCpApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [], selectedCategories)
    if (!eligible.length) throw new Error('No dependency-complete exportable items. Resolve inputs or review exclusions.')
    const { approval } = await fgCpApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await fgCpApi.build(source, options, approval, destination)
    const preview = await fgCpApi.preview(source, artifact)
    const previewEntries = Object.entries(preview.files)
    const previewText = previewEntries.map(([name, file]) => `# === ${name} ===\n${file.text}`).join('\n\n')
    return buildCommandTextConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      previewEntries.length,
      previewText,
      [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_checkpoint.zip', primary: true, download: (asBlob) => fgCpApi.download(source, artifact, 'bundle', asBlob) },
        { id: 'gaia', label: 'Download Gaia (.clish)', filename: 'gaia_config.clish', download: (asBlob) => fgCpApi.download(source, artifact, 'gaia-config', asBlob) },
        { id: 'mgmt', label: 'Download Management (.sh)', filename: 'checkpoint_management.sh', download: (asBlob) => fgCpApi.download(source, artifact, 'management-commands', asBlob) },
      ],
      artifact,
    )
  },
}
