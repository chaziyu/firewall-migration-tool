import { postJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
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
): Promise<UnifiedPreparedState> {
  const { meta, adapter } = resolveAdapter(pairId)
  const state = await adapter.prepare({ pairId, meta, source, matchValues })
  const fields = await fetchBackendRecommendations(pairId, state.fields)
  return { ...state, fields }
}

/** Auto-approve eligible items and build the final conversion artifact for any pair. */
export async function executeUnifiedConversion(
  pairId: string,
  source: SourceEvidence,
  prepared: UnifiedPreparedState,
  matchValues: Record<string, string>,
): Promise<UnifiedConversionResult> {
  const { meta, adapter } = resolveAdapter(pairId)
  return adapter.execute({ pairId, meta, source, prepared, matchValues })
}
