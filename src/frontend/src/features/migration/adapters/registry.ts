import { postJson, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { buildPlan, downloadBundle, downloadCommands } from '../migrationApi'
import { draftDependencies, readyConfigurationKeys, readyDecisionKeys } from '../reviewDrafts'
import type { DecisionDocument, ReviewData } from '../reviewTypes'
import type { DraftRow, MigrationDraft } from '../types'
import * as cpFgApi from '../checkpointToFortigate/migrationApi'
import { approvalSelection as cpFgApprovalSelection } from '../checkpointToFortigate/reviewSelection'
import * as cpPaApi from '../checkpointToPaloAlto/migrationApi'
import { approvalSelection as cpPaApprovalSelection } from '../checkpointToPaloAlto/reviewSelection'
import * as asaFtdApi from '../ciscoAsaToCiscoFtd/migrationApi'
import { approvalSelection as asaFtdApprovalSelection } from '../ciscoAsaToCiscoFtd/reviewSelection'
import * as asaFgApi from '../ciscoAsaToFortigate/migrationApi'
import * as asaPaApi from '../ciscoAsaToPaloAlto/migrationApi'
import * as fgAsaApi from '../fortigateToCiscoAsa/migrationApi'
import * as fgCpApi from '../fortigateToCheckPoint/migrationApi'
import * as fgSrxApi from '../fortigateToJuniperSrx/migrationApi'
import { expandSelection as expandFgSrxSelection, isReviewable as isFgSrxReviewable } from '../fortigateToJuniperSrx/reviewSelection'
import * as paCpApi from '../paloAltoToCheckPoint/migrationApi'
import { approvalSelection as paCpApprovalSelection } from '../paloAltoToCheckPoint/reviewSelection'
import * as paAsaApi from '../paloAltoToCiscoAsa/migrationApi'
import { approvalSelection as paAsaApprovalSelection } from '../paloAltoToCiscoAsa/reviewSelection'
import * as paFtdApi from '../paloAltoToCiscoFtd/migrationApi'
import { approvalSelection as paFtdApprovalSelection } from '../paloAltoToCiscoFtd/reviewSelection'
import * as paFgApi from '../paloAltoToFortigate/migrationApi'
import * as paSrxApi from '../paloAltoToJuniperSrx/migrationApi'
import {
  PA_FG_DEFAULT_OPTIONS,
  UNIFIED_PAIR_CATALOG,
  type UnifiedConversionResult,
  type UnifiedMatchField,
  type UnifiedPreparedState,
} from './contracts'
import {
  buildOptionsFromValues,
  detectFieldRole,
  expandGenericDispositionSelection,
  extractGenericRequirements,
  isMappingField,
  resolveSimpleStatus,
  sourceNameFromKey,
  statusLabelFor,
  summarizePlanItems,
  summarizePreparedScope,
} from './normalization'
import {
  buildAsaPairOptions,
  extractAsaMatchFields,
  normalizeAsaPlanItems,
} from './vendorSuggestions'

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

/** Prepare a migration pair and return only the minimal fields that need user matching (with backend-generated defaults). */
export async function prepareUnifiedMigration(
  pairId: string,
  source: SourceEvidence,
  matchValues: Record<string, string> = {},
): Promise<UnifiedPreparedState> {
  const state = await prepareUnifiedMigrationRaw(pairId, source, matchValues)
  const fields = await fetchBackendRecommendations(pairId, state.fields)
  return { ...state, fields }
}

async function prepareUnifiedMigrationRaw(
  pairId: string,
  source: SourceEvidence,
  matchValues: Record<string, string> = {},
): Promise<UnifiedPreparedState> {
  const meta = UNIFIED_PAIR_CATALOG.find((item) => item.id === pairId)
  if (!meta) throw new Error(`Unsupported migration pair: ${pairId}`)

  if (pairId === 'fortigate_to_palo_alto') {
    const overrides = Object.fromEntries(Object.entries(matchValues).filter(([, v]) => v.trim()).map(([k, v]) => [k, v.trim()]))
    const result = await postMigrationJson<ReviewData & { draft: MigrationDraft }>('/api/migration/design/prepare', source, {
      workflow_mode: 'OFFLINE_EXPORT',
      ...(Object.keys(overrides).length ? { draft_overrides: overrides } : {}),
    })
    const draftByDecisionKey = new Map(
      result.draft.decisions
        .filter((row) => row.decision_key)
        .map((row) => [row.decision_key!, row]),
    )
    const fields: UnifiedMatchField[] = result.decisions.decisions
      .filter((row) => {
        if (row.mode === 'AUTO' || row.mode === 'UNSUPPORTED' || row.review_state === 'CONFIRMED') return false
        if (row.value || row.suggested_value) return false
        return draftByDecisionKey.get(row.key)?.status !== 'UNSUPPORTED'
      })
      .map((row) => {
        const draftRow = draftByDecisionKey.get(row.key)
        const role = detectFieldRole(row.key, row.target_field, row.source_name)
        const groupKind: 'global' | 'mapping' = isMappingField(row.key, row.source_kind) ? 'mapping' : 'global'
        const value = matchValues[row.key] ?? draftRow?.proposed_value ?? ''
        return {
          key: row.key,
          label: `${row.source_name} (${(row.target_field || 'target').replaceAll('_', ' ')})`,
          scope: row.source_vdom || undefined,
          value,
          autoFilled: Boolean(!matchValues[row.key] && draftRow?.proposed_value),
          placeholder: role === 'target_interface' ? 'e.g. ethernet1/1' : 'Enter target value',
          groupKind,
          sourceName: row.source_name,
          fieldRole: role,
        }
      })
    const readyCount = result.draft.configuration.filter((row) => row.status === 'READY').length
    const manualCount = result.draft.configuration.filter((row) => row.status === 'UNSUPPORTED').length
    const blockedCount = result.draft.configuration.length - readyCount - manualCount
    return {
      pairId,
      targetLabel: meta.targetLabel,
      fields,
      scopeFamilies: summarizePreparedScope(result.draft.configuration),
      readyCount,
      blockedCount,
      manualCount,
      totalCount: result.draft.configuration.length,
      raw: result,
    }
  }

  if (pairId === 'palo_alto_to_fortigate') {
    const baseOptions = buildOptionsFromValues(PA_FG_DEFAULT_OPTIONS, matchValues)
    const result = await paFgApi.prepare(source, baseOptions)
    const fields: UnifiedMatchField[] = (result.requirements.decisions ?? [])
      .filter((req) => req.mode !== 'AUTO' && (req.value === null || req.value === undefined || String(req.value).trim() === '') && !matchValues[req.key]?.trim())
      .map((req) => {
        const role = detectFieldRole(req.key, req.field, req.label)
        const groupKind: 'global' | 'mapping' = isMappingField(req.key) ? 'mapping' : 'global'
        return {
          key: req.key,
          label: req.label,
          value: matchValues[req.key] ?? '',
          choices: req.choices?.length ? req.choices : undefined,
          groupKind,
          sourceName: groupKind === 'mapping' ? sourceNameFromKey(req.key, role) : undefined,
          fieldRole: role,
        }
      })
    const items = result.draft.configuration ?? []
    const readyCount = items.filter((r) => ['CREATE', 'REUSE'].includes(r.render_disposition) && !r.blocking_reasons.length).length
    const manualCount = items.filter((r) => ['MANUAL', 'UNSUPPORTED', 'SKIP'].includes(r.render_disposition)).length
    const blockedCount = items.length - readyCount - manualCount
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'fortigate_to_cisco_asa') {
    const baseOptions = buildOptionsFromValues(
      { source_vdom: '', target_context: '', target_version: '', target_mode: '', interfaces: {}, source_timezone: '', target_timezone: '', nat_evidence: {} },
      matchValues,
    )
    const result = await fgAsaApi.prepare(source, baseOptions as Parameters<typeof fgAsaApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'fortigate_to_juniper_srx') {
    const baseOptions = buildOptionsFromValues(
      { source_vdom: '', target_context: '', target_version: '', target_mode: '', routing_table: '', timezone: '', interfaces: {}, zones: {} },
      matchValues,
    )
    const result = await fgSrxApi.prepare(source, baseOptions as Parameters<typeof fgSrxApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => isFgSrxReviewable(i)).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'fortigate_to_checkpoint') {
    const baseOptions = buildOptionsFromValues(
      { target_mode: 'new', source_vdom: '', management_target: '', management_domain: '', management_api_version: '1.8.1', gaia_target: '', policy_package: '', access_layer: '', install_on: [], insertion_anchor: '', insertion_relation: '', target_cleanup_action: '' },
      matchValues,
    )
    const result = await fgCpApi.prepare(source, baseOptions as Parameters<typeof fgCpApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition)).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'palo_alto_to_juniper_srx') {
    const baseOptions = buildOptionsFromValues(
      { source_scope: null, target_context: 'standalone', target_version: '25.2R1', target_mode: 'standalone', interfaces: {}, zones: {}, interface_zones: {}, routing_table: 'inet.0', vlan_interfaces_available: true },
      matchValues,
    )
    const result = await paSrxApi.prepare(source, baseOptions as Parameters<typeof paSrxApi.prepare>[1])
    const fields = extractGenericRequirements(
      (result.requirements?.decisions ?? []).map((d) => ({
        key: d.key,
        label: `${d.source_name} (${d.family})`,
        source_kind: d.family,
        source_name: d.source_name,
        value: d.mode === 'AUTO' ? 'AUTO' : d.value,
      })),
      matchValues,
    )
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = result.report.coverage?.manual_records ?? items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: Math.max(0, items.length - readyCount - manualCount), manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'palo_alto_to_cisco_asa') {
    const baseOptions = buildOptionsFromValues(
      { source_scope: null, target_context: 'single', target_version: '9.20', target_mode: 'routed', interfaces: {}, new_target_confirmed: false, routing_complete: false, permit_inter_interface: false, permit_intra_interface: false, ace_limit: 256 },
      matchValues,
    )
    const result = await paAsaApi.prepare(source, baseOptions as Parameters<typeof paAsaApi.prepare>[1])
    const fields = extractGenericRequirements(
      (result.requirements?.decisions ?? []).map((d) => ({
        key: d.key,
        label: `${d.source_name} (${d.family})`,
        source_kind: d.family,
        source_name: d.source_name,
        value: d.mode === 'AUTO' ? 'AUTO' : d.value,
      })),
      matchValues,
    )
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'palo_alto_to_checkpoint') {
    const baseOptions = buildOptionsFromValues(
      { source_scope: '', target_mode: 'new', management_target: '', management_domain: '', management_api_version: '1.8.1', gaia_target: '', policy_package: '', access_layer: '', install_on: [], insertion_anchor: '', insertion_relation: '', target_cleanup_action: '' },
      matchValues,
    )
    const result = await paCpApi.prepare(source, baseOptions as Parameters<typeof paCpApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'cisco_asa_to_fortigate' || pairId === 'cisco_asa_to_palo_alto') {
    const api = pairId === 'cisco_asa_to_fortigate' ? asaFgApi : asaPaApi
    const options = buildAsaPairOptions(pairId, matchValues)
    const result = await api.review(source, options)
    const fields = extractAsaMatchFields(pairId, result, matchValues)
    const items = normalizeAsaPlanItems(result.plan?.items ?? [])
    const readyCount = items.filter((i) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(i.render_disposition ?? '') && !(i.blockers?.length ?? 0)).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED', 'SKIP'].includes(i.render_disposition ?? '')).length
    return {
      pairId,
      targetLabel: meta.targetLabel,
      fields,
      scopeFamilies: summarizePreparedScope(items),
      readyCount,
      blockedCount: items.length - readyCount - manualCount,
      manualCount,
      totalCount: items.length,
      raw: result,
    }
  }

  if (pairId === 'cisco_asa_to_cisco_ftd') {
    const baseOptions = buildOptionsFromValues(
      {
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
      },
      matchValues,
    )
    const result = await asaFtdApi.prepare(source, baseOptions as Parameters<typeof asaFtdApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return {
      pairId,
      targetLabel: meta.targetLabel,
      fields,
      scopeFamilies: summarizePreparedScope(items),
      readyCount,
      blockedCount: items.length - readyCount - manualCount,
      manualCount,
      totalCount: items.length,
      raw: result,
    }
  }

  if (pairId === 'checkpoint_to_palo_alto') {
    const baseOptions = buildOptionsFromValues(
      { source_domain: '', policy_package: '', access_layer: '', source_gateway: '', gaia_gateway: '', target_vsys: 'vsys1', virtual_router: 'default', target_version: '11.1', interface_mapping: {}, zone_mapping: {} },
      matchValues,
    )
    const result = await cpPaApi.prepare(source, baseOptions as Parameters<typeof cpPaApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'checkpoint_to_fortigate') {
    const baseOptions = buildOptionsFromValues(
      { source_domain: '', policy_package: '', access_layer: '', source_gateway: '', gaia_gateway: '', target_vdom: 'root', target_version: '7.4.6', interface_mapping: {}, zone_mapping: {} },
      matchValues,
    )
    const result = await cpFgApi.prepare(source, baseOptions as Parameters<typeof cpFgApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  // palo_alto_to_cisco_ftd
  const baseOptions = buildOptionsFromValues(
    { source_scope: '', target_mode: 'new', manager_target: '', domain_id: '', domain_name: '', fmc_api_version: '7.7.0', policy_name: '', target_device_id: '', target_device_name: '' },
    matchValues,
  )
  const result = await paFtdApi.prepare(source, baseOptions as Parameters<typeof paFtdApi.prepare>[1])
  const fields = extractGenericRequirements(result.requirements, matchValues)
  const items = result.report.items ?? []
  const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
  const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
  return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
}

/** Auto-approve eligible items and build the final conversion artifact for any pair. */
export async function executeUnifiedConversion(
  pairId: string,
  source: SourceEvidence,
  prepared: UnifiedPreparedState,
  matchValues: Record<string, string>,
): Promise<UnifiedConversionResult> {
  const meta = UNIFIED_PAIR_CATALOG.find((item) => item.id === pairId)!

  if (pairId === 'fortigate_to_palo_alto') {
    const review = prepared.raw as ReviewData & { draft: MigrationDraft }
    const rows: DraftRow[] = [...review.draft.decisions, ...review.draft.configuration]
    const selectedGroups = draftDependencies(
      rows,
      [...readyConfigurationKeys(rows, []), ...readyDecisionKeys(rows, [])],
      [],
    )
    const approved = await postMigrationJson<{ decision_document: DecisionDocument }>('/api/migration/design/approve', source, {
      workflow_mode: review.draft.context.workflow_mode ?? 'OFFLINE_EXPORT',
      ...(review.draft.context.reference_role ? { reference_role: review.draft.context.reference_role } : {}),
      decision_document: { ...(review.decision_document ?? {}), decisions: review.decisions.decisions },
      draft: review.draft,
      draft_digest: review.draft.digest,
      draft_overrides: review.draft.context.overrides,
      selected_groups: selectedGroups,
      service_name_overrides: review.draft.context.service_names ?? {},
      conversion_settings: review.draft.context.conversion_settings ?? {},
    })
    const artifact = await buildPlan(source, approved.decision_document, null, undefined, 'offline')
    const configByItemKey = new Map<string, Record<string, unknown>>()
    for (const row of review.draft.configuration) {
      if (row.item_key && row.configuration) {
        configByItemKey.set(row.item_key, row.configuration)
      }
    }
    const summary = summarizePlanItems((artifact.report.items ?? []) as Parameters<typeof summarizePlanItems>[0], configByItemKey)
    const status = resolveSimpleStatus(artifact.plan_status, summary.convertedTotal, summary.excludedCount)
    const partialSuffix = status === 'PARTIAL' ? '_PARTIAL' : ''
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.artifact.command_count,
      commandPreview: artifact.artifact.commands.join('\n'),
      downloads: [
        { id: 'commands', label: 'Download .set', filename: `palo_alto_config${partialSuffix}.set`, primary: true, download: () => downloadCommands(artifact) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: `migration_fortigate_to_palo_alto${partialSuffix}.zip`, download: () => downloadBundle(artifact, source) },
      ],
    }
  }

  if (pairId === 'palo_alto_to_fortigate') {
    const review = prepared.raw as Awaited<ReturnType<typeof paFgApi.prepare>>
    const options = buildOptionsFromValues(PA_FG_DEFAULT_OPTIONS, matchValues) as Parameters<typeof paFgApi.approve>[1]
    const eligibleKeys = review.draft.configuration
      .filter((r) => ['CREATE', 'REUSE'].includes(r.render_disposition) && !r.blocking_reasons.length)
      .map((r) => r.key)
    if (eligibleKeys.length === 0) {
      const summary = summarizePlanItems(review.draft.configuration ?? [])
      const status = resolveSimpleStatus('NO_CHANGES', summary.convertedTotal, summary.excludedCount)
      return {
        pairId,
        targetLabel: meta.targetLabel,
        status,
        statusLabel: statusLabelFor(status),
        ...summary,
        commandCount: 0,
        commandPreview: '',
        downloads: [],
      }
    }
    const eligible = paFgApi.approvalSelection(review.draft.configuration, eligibleKeys)
    const { approval } = await paFgApi.approve(source, options, null, review.draft, eligible)
    const { artifact } = await paFgApi.build(source, options, null, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.commands.join('\n'),
      downloads: [
        { id: 'commands', label: 'Download .conf', filename: 'fortigate_config.conf', primary: true, download: () => paFgApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_fortigate.zip', download: () => paFgApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'fortigate_to_cisco_asa') {
    const review = prepared.raw as Awaited<ReturnType<typeof fgAsaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof fgAsaApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [])
    const { approval } = await fgAsaApi.approve(source, options, review.draft, eligible)
    const { artifact } = await fgAsaApi.build(source, options, approval)
    const preview = await fgAsaApi.commandPreview(artifact)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: preview.text,
      downloads: [
        { id: 'commands', label: 'Download .cfg', filename: 'asa_config.cfg', primary: true, download: () => fgAsaApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_cisco_asa.zip', download: () => fgAsaApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'fortigate_to_juniper_srx') {
    const review = prepared.raw as Awaited<ReturnType<typeof fgSrxApi.prepare>>
    const options = buildOptionsFromValues((review.options ?? {}) as unknown as Record<string, unknown>, matchValues) as Parameters<typeof fgSrxApi.approve>[1]
    const eligible = expandFgSrxSelection(review.report.items ?? [], (review.report.items ?? []).filter(isFgSrxReviewable).map((i) => i.key))
    const { approval } = await fgSrxApi.approve(source, options, review.draft, eligible)
    const { artifact } = await fgSrxApi.build(source, options, approval)
    const preview = await fgSrxApi.commandPreview(artifact)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: preview.text,
      downloads: [
        { id: 'commands', label: 'Download .set', filename: 'srx_config.set', primary: true, download: () => fgSrxApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_juniper_srx.zip', download: () => fgSrxApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'fortigate_to_checkpoint') {
    const review = prepared.raw as Awaited<ReturnType<typeof fgCpApi.prepare>>
    const options = buildOptionsFromValues((review.options ?? {}) as unknown as Record<string, unknown>, matchValues) as Parameters<typeof fgCpApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [])
    const { approval } = await fgCpApi.approve(source, options, review.draft, eligible)
    const { artifact } = await fgCpApi.build(source, options, approval)
    const preview = await fgCpApi.preview(source, artifact)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    const previewText = Object.entries(preview.files).map(([name, file]) => `# === ${name} ===\n${file.text}`).join('\n\n')
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: Object.keys(preview.files).length,
      commandPreview: previewText,
      downloads: [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_checkpoint.zip', primary: true, download: () => fgCpApi.download(source, artifact, 'bundle') },
        { id: 'gaia', label: 'Download Gaia (.clish)', filename: 'gaia_config.clish', download: () => fgCpApi.download(source, artifact, 'gaia-config') },
        { id: 'mgmt', label: 'Download Management (.sh)', filename: 'checkpoint_management.sh', download: () => fgCpApi.download(source, artifact, 'management-commands') },
      ],
    }
  }

  if (pairId === 'palo_alto_to_juniper_srx') {
    const review = prepared.raw as Awaited<ReturnType<typeof paSrxApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paSrxApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [])
    const { approval } = await paSrxApi.approve(source, options, review.draft, eligible)
    const { artifact } = await paSrxApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.command_text,
      downloads: [
        { id: 'commands', label: 'Download .set', filename: 'srx_config.set', primary: true, download: () => paSrxApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_juniper_srx.zip', download: () => paSrxApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'palo_alto_to_cisco_asa') {
    const review = prepared.raw as Awaited<ReturnType<typeof paAsaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paAsaApi.approve>[1]
    const eligible = paAsaApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await paAsaApi.approve(source, options, review.draft, eligible)
    const { artifact } = await paAsaApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.command_text,
      downloads: [
        { id: 'commands', label: 'Download .cfg', filename: 'asa_config.cfg', primary: true, download: () => paAsaApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_cisco_asa.zip', download: () => paAsaApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'palo_alto_to_checkpoint') {
    const review = prepared.raw as Awaited<ReturnType<typeof paCpApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paCpApi.approve>[1]
    const eligible = paCpApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await paCpApi.approve(source, options, review.draft, eligible)
    const { artifact } = await paCpApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    const previewText = Object.entries(artifact.files ?? {}).map(([name, file]) => `# === ${name} ===\n${file.content}`).join('\n\n')
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: Object.keys(artifact.files ?? {}).length,
      commandPreview: previewText,
      downloads: [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_checkpoint.zip', primary: true, download: () => paCpApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'cisco_asa_to_fortigate' || pairId === 'cisco_asa_to_palo_alto') {
    const isFg = pairId === 'cisco_asa_to_fortigate'
    const api = isFg ? asaFgApi : asaPaApi
    const options = buildAsaPairOptions(pairId, matchValues)
    const review = await api.review(source, options)
    const items = normalizeAsaPlanItems(review.plan?.items ?? [])
    const summary = summarizePlanItems(items)
    const planStatus = review.deployment_ready ? 'READY' : (summary.convertedTotal > 0 ? 'PARTIAL' : 'BLOCKED')
    const status = resolveSimpleStatus(planStatus, summary.convertedTotal, summary.excludedCount)
    const commands = review.deployable_commands?.length ? review.deployable_commands : (review.candidate_commands ?? [])
    const ext = isFg ? 'conf' : 'set'
    const primaryFilename = review.deployment_ready ? `deployable_config.${ext}` : `candidate_config.${ext}`
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: commands.length,
      commandPreview: commands.join('\n'),
      downloads: [
        { id: 'commands', label: `Download .${ext}`, filename: primaryFilename, primary: true, download: () => api.download(source, options, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: `migration_${pairId}.zip`, download: () => api.download(source, options, 'bundle') },
      ],
    }
  }

  if (pairId === 'cisco_asa_to_cisco_ftd') {
    const review = prepared.raw as Awaited<ReturnType<typeof asaFtdApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof asaFtdApi.approve>[1]
    const eligible = asaFtdApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await asaFtdApi.approve(source, options, review.draft, eligible)
    const { artifact } = await asaFtdApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    const previewText = Object.entries(artifact.files ?? {}).map(([name, file]) => `# === ${name} ===\n${file.content}`).join('\n\n')
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: Object.keys(artifact.files ?? {}).length,
      commandPreview: previewText,
      downloads: [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_cisco_asa_to_cisco_ftd.zip', primary: true, download: () => asaFtdApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'checkpoint_to_palo_alto') {
    const review = prepared.raw as Awaited<ReturnType<typeof cpPaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof cpPaApi.approve>[1]
    const eligible = cpPaApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await cpPaApi.approve(source, options, review.draft, eligible)
    const { artifact } = await cpPaApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.command_text,
      downloads: [
        { id: 'commands', label: 'Download .set', filename: 'palo_alto_config.set', primary: true, download: () => cpPaApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_checkpoint_to_palo_alto.zip', download: () => cpPaApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'checkpoint_to_fortigate') {
    const review = prepared.raw as Awaited<ReturnType<typeof cpFgApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof cpFgApi.approve>[1]
    const eligible = cpFgApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await cpFgApi.approve(source, options, review.draft, eligible)
    const { artifact } = await cpFgApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.command_text,
      downloads: [
        { id: 'commands', label: 'Download .conf', filename: 'fortigate_config.conf', primary: true, download: () => cpFgApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_checkpoint_to_fortigate.zip', download: () => cpFgApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  // palo_alto_to_cisco_ftd
  const review = prepared.raw as Awaited<ReturnType<typeof paFtdApi.prepare>>
  const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paFtdApi.approve>[1]
  const eligible = paFtdApprovalSelection(
    review.report.items,
    review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
  )
  const { approval } = await paFtdApi.approve(source, options, review.draft, eligible)
  const { artifact } = await paFtdApi.build(source, options, approval)
  const summary = summarizePlanItems(artifact.report.items ?? [])
  const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
  const previewText = Object.entries(artifact.files ?? {}).map(([name, file]) => `# === ${name} ===\n${file.content}`).join('\n\n')
  return {
    pairId,
    targetLabel: meta.targetLabel,
    status,
    statusLabel: statusLabelFor(status),
    ...summary,
    commandCount: Object.keys(artifact.files ?? {}).length,
    commandPreview: previewText,
    downloads: [
      { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_cisco_ftd.zip', primary: true, download: () => paFtdApi.download(source, artifact, 'bundle') },
    ],
  }
}
