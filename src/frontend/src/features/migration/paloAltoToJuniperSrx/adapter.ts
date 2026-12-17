import type { MigrationAdapter } from '../adapters/contracts'
import {
  buildCommandTextConversionResult,
  buildOptionsFromValues,
  buildStandardPreparedState,
  decisionRequirementsToGeneric,
  expandGenericDispositionSelection,
  extractGenericRequirements,
} from '../adapters/normalization'
import * as paSrxApi from './migrationApi'

const DEFAULT_PREPARE_OPTIONS = {
  source_scope: null,
  target_context: 'standalone',
  target_version: '25.2R1',
  target_mode: 'standalone',
  interfaces: {},
  zones: {},
  interface_zones: {},
  routing_table: 'inet.0',
  vlan_interfaces_available: true,
}

export const paloAltoToJuniperSrxAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, destination }) {
    const baseOptions = buildOptionsFromValues(DEFAULT_PREPARE_OPTIONS, matchValues)
    const result = await paSrxApi.prepare(source, baseOptions as Parameters<typeof paSrxApi.prepare>[1], destination)
    const fields = extractGenericRequirements(decisionRequirementsToGeneric(result.requirements?.decisions), matchValues)
    const items = result.report.items ?? []
    return buildStandardPreparedState(pairId, meta.targetLabel, fields, items, result, {
      manualCountOverride: result.report.coverage?.manual_records,
    })
  },

  async execute({ pairId, meta, source, prepared, matchValues, destination, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof paSrxApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paSrxApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [], selectedCategories)
    const { approval } = await paSrxApi.approve(source, options, review.draft, eligible, destination)
    const { artifact } = await paSrxApi.build(source, options, approval, destination)
    return buildCommandTextConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.command_count,
      artifact.command_text,
      [
        { id: 'commands', label: 'Download .set', filename: 'srx_config.set', primary: true, download: () => paSrxApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_juniper_srx.zip', download: () => paSrxApi.download(source, artifact, 'bundle') },
      ],
    )
  },
}
