import { postJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { MigrationPairOption } from '../../source/types'
import { normalizeAsaPlanItems } from './vendorSuggestions'
import { coverageReviewRows, summarizePlanItems } from './normalization'
import type { AsaMigrationPlanItem } from '../ciscoAsaToFortigate/migrationApi'
import { checkpointToFortigateAdapter } from '../checkpointToFortigate/adapter'
import { checkpointToPaloAltoAdapter } from '../checkpointToPaloAlto/adapter'
import { ciscoAsaToFortigateAdapter } from '../ciscoAsaToFortigate/adapter'
import { ciscoAsaToPaloAltoAdapter } from '../ciscoAsaToPaloAlto/adapter'
import { fortigateToPaloAltoAdapter } from '../fortigateToPaloAlto/adapter'
import { paloAltoToFortigateAdapter } from '../paloAltoToFortigate/adapter'
import {
  UNIFIED_PAIR_CATALOG,
  type MigrationAdapter,
  type PlanItemLike,
  type UnifiedPairMeta,
  type UnifiedConversionResult,
  type UnifiedMatchField,
  type UnifiedPreparedState,
} from './contracts'

const ADAPTER_REGISTRY: Record<string, MigrationAdapter> = {
  fortigate_to_palo_alto: fortigateToPaloAltoAdapter,
  palo_alto_to_fortigate: paloAltoToFortigateAdapter,
  cisco_asa_to_fortigate: ciscoAsaToFortigateAdapter,
  cisco_asa_to_palo_alto: ciscoAsaToPaloAltoAdapter,
  checkpoint_to_palo_alto: checkpointToPaloAltoAdapter,
  checkpoint_to_fortigate: checkpointToFortigateAdapter,
}

export function supportsSelectiveConversion(pairId: string): boolean {
  return Boolean(ADAPTER_REGISTRY[pairId]) && !['cisco_asa_to_fortigate', 'cisco_asa_to_palo_alto'].includes(pairId)
}

export function availableMigrationPairs(pairs: MigrationPairOption[], vendor?: string): UnifiedPairMeta[] {
  return UNIFIED_PAIR_CATALOG.flatMap((local) => {
    const pair = pairs.find((row) => row.pair_id === local.id && row.export_available &&
      row.source_vendor === local.sourceVendor && row.target_vendor === local.targetVendor)
    if (!pair || !ADAPTER_REGISTRY[local.id] || local.sourceVendor !== vendor) return []
    return [{
      ...local,
      baseline: pair.supported_target_versions?.join(' / ') || local.baseline,
      activationSteps: pair.activation_steps,
      selectiveAvailable: supportsSelectiveConversion(local.id),
    }]
  })
}

export function previewReviewItems(pairId: string, raw: unknown) {
  const review = raw as { draft?: { configuration?: PlanItemLike[] }; report?: { items?: PlanItemLike[]; coverage?: { records?: PlanItemLike[]; unplanned?: PlanItemLike[] } }; plan?: { items?: AsaMigrationPlanItem[] } } | null
  const items = (pairId === 'cisco_asa_to_fortigate' || pairId === 'cisco_asa_to_palo_alto') && review?.plan?.items
    ? normalizeAsaPlanItems(review.plan.items)
    : review?.draft?.configuration ?? review?.report?.items ?? []
  const summary = summarizePlanItems([...items.filter(item => !item.scope_excluded), ...(pairId.startsWith('fortigate_to_') && pairId !== 'fortigate_to_palo_alto' ? coverageReviewRows(review?.report?.coverage) : [])])
  return [...summary.convertedItems, ...summary.excludedItems]
}

export function partialExportFilename(filename: string): string {
  if (/_PARTIAL(?:\.[^.]+)?$/i.test(filename)) return filename
  const dot = filename.lastIndexOf('.')
  return dot > 0 ? filename.slice(0, dot) + '_PARTIAL' + filename.slice(dot) : filename + '_PARTIAL'
}

async function fetchBackendRecommendations(
  pairId: string,
  fields: UnifiedMatchField[],
): Promise<UnifiedMatchField[]> {
  const eligible = fields.filter(field => field.autoSuggest !== false)
  if (!eligible.some(field => !field.value.trim())) return fields
  const res = await postJson<{ fields?: UnifiedMatchField[] }>('/api/migration/recommendations', {
    pair_id: pairId,
    fields: eligible,
  })
  if (!Array.isArray(res?.fields)) return fields
  const suggestions = new Map(res.fields.map(field => [field.key, field]))
  return fields.map(field => field.autoSuggest === false ? field : suggestions.get(field.key) ?? field)
}

function resolveAdapter(pairId: string) {
  const meta = UNIFIED_PAIR_CATALOG.find((item) => item.id === pairId)
  const adapter = ADAPTER_REGISTRY[pairId]
  if (!meta || !adapter) {
    throw new Error(`Unsupported migration pair: ${pairId}`)
  }
  return { meta, adapter }
}

/** Prepare a migration pair and return only the minimal fields that need user matching (with backend-generated defaults). */
export async function prepareUnifiedMigration(
  pairId: string,
  source: SourceEvidence,
  matchValues: Record<string, string> = {},
  includeReviewItems = true,
): Promise<UnifiedPreparedState> {
  const { meta, adapter } = resolveAdapter(pairId)
  const state = await adapter.prepare({ pairId, meta, source, matchValues })
  const fields = pairId === 'fortigate_to_palo_alto' ? state.fields : await fetchBackendRecommendations(pairId, state.fields)
  return { ...state, fields, ...(includeReviewItems ? { reviewItems: previewReviewItems(pairId, state.raw) } : {}) }
}

/** Build an offline artifact from the engineer-reviewed prepared state. */
export async function executeUnifiedConversion(
  pairId: string,
  source: SourceEvidence,
  prepared: UnifiedPreparedState,
  matchValues: Record<string, string>,
  selectedCategories?: string[],
): Promise<UnifiedConversionResult> {
  const { meta, adapter } = resolveAdapter(pairId)
  if (prepared.pairId !== pairId) throw new Error('The reviewed conversion belongs to a different pair')
  if (selectedCategories !== undefined) {
    if (!supportsSelectiveConversion(pairId)) throw new Error('This pair requires full candidate export')
    const available = new Set((prepared.reviewItems ?? []).filter((item) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(item.disposition)).map((item) => item.category))
    if (!selectedCategories.length || selectedCategories.some((category) => !available.has(category))) throw new Error('Select at least one currently available conversion category')
  }
  const result = await adapter.execute({ pairId, meta, source, prepared, matchValues, selectedCategories })
  if (selectedCategories !== undefined) {
    return {
      ...result,
      selectedCategories: [...selectedCategories],
      status: 'PARTIAL',
      statusLabel: 'Selective candidate — not a complete firewall migration',
      downloads: result.downloads.map((item) => ({ ...item, filename: partialExportFilename(item.filename) })),
    }
  }
  return result.status === 'PARTIAL' ? {
    ...result,
    downloads: result.downloads.map((item) => ({ ...item, filename: partialExportFilename(item.filename) })),
  } : result
}
