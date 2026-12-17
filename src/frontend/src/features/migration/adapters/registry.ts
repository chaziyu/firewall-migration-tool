import { postJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { MigrationPairOption } from '../../source/types'
import { normalizeAsaPlanItems } from './vendorSuggestions'
import { summarizePlanItems } from './normalization'
import type { AsaMigrationPlanItem } from '../ciscoAsaToFortigate/migrationApi'
import { checkpointToFortigateAdapter } from '../checkpointToFortigate/adapter'
import { checkpointToPaloAltoAdapter } from '../checkpointToPaloAlto/adapter'
import { ciscoAsaToCiscoFtdAdapter } from '../ciscoAsaToCiscoFtd/adapter'
import { ciscoAsaToFortigateAdapter } from '../ciscoAsaToFortigate/adapter'
import { ciscoAsaToPaloAltoAdapter } from '../ciscoAsaToPaloAlto/adapter'
import { fortigateToCheckPointAdapter } from '../fortigateToCheckPoint/adapter'
import { fortigateToCiscoAsaAdapter } from '../fortigateToCiscoAsa/adapter'
import { fortigateToJuniperSrxAdapter } from '../fortigateToJuniperSrx/adapter'
import { fortigateToPaloAltoAdapter } from '../fortigateToPaloAlto/adapter'
import { paloAltoToCheckPointAdapter } from '../paloAltoToCheckPoint/adapter'
import { paloAltoToCiscoAsaAdapter } from '../paloAltoToCiscoAsa/adapter'
import { paloAltoToCiscoFtdAdapter } from '../paloAltoToCiscoFtd/adapter'
import { paloAltoToFortigateAdapter } from '../paloAltoToFortigate/adapter'
import { paloAltoToJuniperSrxAdapter } from '../paloAltoToJuniperSrx/adapter'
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
  fortigate_to_cisco_asa: fortigateToCiscoAsaAdapter,
  fortigate_to_juniper_srx: fortigateToJuniperSrxAdapter,
  fortigate_to_checkpoint: fortigateToCheckPointAdapter,
  palo_alto_to_fortigate: paloAltoToFortigateAdapter,
  palo_alto_to_juniper_srx: paloAltoToJuniperSrxAdapter,
  palo_alto_to_cisco_asa: paloAltoToCiscoAsaAdapter,
  palo_alto_to_checkpoint: paloAltoToCheckPointAdapter,
  palo_alto_to_cisco_ftd: paloAltoToCiscoFtdAdapter,
  cisco_asa_to_fortigate: ciscoAsaToFortigateAdapter,
  cisco_asa_to_palo_alto: ciscoAsaToPaloAltoAdapter,
  cisco_asa_to_cisco_ftd: ciscoAsaToCiscoFtdAdapter,
  checkpoint_to_palo_alto: checkpointToPaloAltoAdapter,
  checkpoint_to_fortigate: checkpointToFortigateAdapter,
}

// Only adapters whose full destination-evidence round trip has been wired here.
const TARGET_UPLOAD_PAIRS = new Set([
  'fortigate_to_palo_alto', 'palo_alto_to_fortigate',
  'cisco_asa_to_fortigate', 'cisco_asa_to_palo_alto',
])

export function availableMigrationPairs(pairs: MigrationPairOption[], vendor?: string): UnifiedPairMeta[] {
  return UNIFIED_PAIR_CATALOG.flatMap((local) => {
    const pair = pairs.find((row) => row.pair_id === local.id && row.export_available &&
      row.source_vendor === local.sourceVendor && row.target_vendor === local.targetVendor)
    if (!pair || !ADAPTER_REGISTRY[local.id] || local.sourceVendor !== vendor) return []
    return [{
      ...local,
      baseline: pair.supported_target_versions?.join(' / ') || local.baseline,
      destinationComparison: pair.destination_comparison,
      executionMode: pair.execution_mode,
      activationSteps: pair.activation_steps,
      targetUploadAvailable: pair.destination_aware_available && TARGET_UPLOAD_PAIRS.has(local.id),
    }]
  })
}

function previewReviewItems(pairId: string, raw: unknown) {
  const review = raw as { draft?: { configuration?: PlanItemLike[] }; report?: { items?: PlanItemLike[] }; plan?: { items?: AsaMigrationPlanItem[] } } | null
  const items = (pairId === 'cisco_asa_to_fortigate' || pairId === 'cisco_asa_to_palo_alto') && review?.plan?.items
    ? normalizeAsaPlanItems(review.plan.items)
    : review?.draft?.configuration ?? review?.report?.items ?? []
  const summary = summarizePlanItems(items)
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
  if (!fields.length) return fields
  const res = await postJson<{ fields?: UnifiedMatchField[] }>('/api/migration/recommendations', {
    pair_id: pairId,
    fields,
  })
  return Array.isArray(res?.fields) ? res.fields : fields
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
  targetSource?: SourceEvidence | null,
): Promise<UnifiedPreparedState> {
  const { meta, adapter } = resolveAdapter(pairId)
  if (targetSource && !TARGET_UPLOAD_PAIRS.has(pairId)) throw new Error('Target upload is not yet available for this pair in the unified workspace')
  const state = await adapter.prepare({ pairId, meta, source, matchValues, targetSource })
  const fields = await fetchBackendRecommendations(pairId, state.fields)
  return { ...state, fields, reviewItems: previewReviewItems(pairId, state.raw) }
}

/** Build an offline artifact from the engineer-reviewed prepared state. */
export async function executeUnifiedConversion(
  pairId: string,
  source: SourceEvidence,
  prepared: UnifiedPreparedState,
  matchValues: Record<string, string>,
  targetSource?: SourceEvidence | null,
): Promise<UnifiedConversionResult> {
  const { meta, adapter } = resolveAdapter(pairId)
  if (prepared.pairId !== pairId) throw new Error('The reviewed conversion belongs to a different pair')
  if (targetSource && !TARGET_UPLOAD_PAIRS.has(pairId)) throw new Error('Target upload is not yet available for this pair')
  const result = await adapter.execute({ pairId, meta, source, prepared, matchValues, targetSource })
  return result.status === 'PARTIAL' ? {
    ...result,
    downloads: result.downloads.map((item) => ({ ...item, filename: partialExportFilename(item.filename) })),
  } : result
}
