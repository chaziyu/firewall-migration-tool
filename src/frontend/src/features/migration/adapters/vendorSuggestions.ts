import type * as asaFgApi from '../ciscoAsaToFortigate/migrationApi'
import type * as asaPaApi from '../ciscoAsaToPaloAlto/migrationApi'
import type { MigrationAdapter, PlanItemLike, UnifiedMatchField } from './contracts'
import { resolveSimpleStatus, statusLabelFor, summarizePlanItems, summarizePreparedScope } from './normalization'

/** Serialize flat UI matchValues into the nested option DTO expected by ASA pair endpoints. */
export function buildAsaPairOptions(pairId: string, matchValues: Record<string, string>): Record<string, unknown> {
  const interfaceMapping: Record<string, string> = {}
  const zoneMapping: Record<string, string> = {}
  for (const [key, value] of Object.entries(matchValues)) {
    const trimmed = value.trim()
    if (!trimmed) continue
    if (key.startsWith('interface_mapping.')) {
      interfaceMapping[key.slice('interface_mapping.'.length)] = trimmed
    } else if (key.startsWith('zone_mapping.')) {
      zoneMapping[key.slice('zone_mapping.'.length)] = trimmed
    }
  }
  const sourceContext = matchValues.source_context?.trim()
  const base: Record<string, unknown> = pairId === 'cisco_asa_to_palo_alto'
    ? {
        target_vsys: matchValues.target_vsys?.trim() || 'vsys1',
        virtual_router: matchValues.virtual_router?.trim() || 'default',
        interface_mapping: interfaceMapping,
        zone_mapping: zoneMapping,
        allow_default_route_egress: true,
      }
    : {
        target_vdom: matchValues.target_vdom?.trim() || 'root',
        interface_mapping: interfaceMapping,
        zone_mapping: zoneMapping,
        allow_default_route_egress: true,
      }
  if (sourceContext) {
    base.source_context = sourceContext
  }
  return base
}

export function normalizeAsaPlanItems(items: asaFgApi.AsaMigrationPlanItem[]): PlanItemLike[] {
  const blockedValidation = new Set(['BLOCKED', 'CONFLICT', 'DEPENDENCY_BLOCKED', 'SEMANTIC_BLOCKED'])
  return items.map((item) => {
    const planningStatus = (item.planning_status ?? '').toUpperCase()
    const targetAction = (item.target_action ?? '').toUpperCase()
    const validationStatus = (item.validation_status ?? '').toUpperCase()
    let renderDisposition = 'MANUAL'
    if (planningStatus === 'SUPPORTED') {
      if (blockedValidation.has(validationStatus)) {
        renderDisposition = 'BLOCK'
      } else if (targetAction === 'NONE') {
        renderDisposition = 'MANUAL'
      } else {
        renderDisposition = targetAction || 'CREATE'
      }
    }
    const isBlocked = planningStatus !== 'SUPPORTED' || blockedValidation.has(validationStatus)
    const blockers = isBlocked
      ? (item.reasons?.length ? item.reasons : item.decision_codes)
      : []
    return {
      item_key: item.item_id,
      family: item.family,
      render_disposition: renderDisposition,
      source_name: item.source_references?.join(', ') || item.target_name || item.item_id,
      target_name: item.target_name ?? null,
      source_scope: item.source_context ?? null,
      target_vdom: item.target_vdom ?? null,
      target_vsys: item.target_vsys ?? null,
      settings: (item.settings ?? item.canonical_fields) as Record<string, unknown> | undefined,
      blockers,
      reasons: item.reasons,
      dependencies: item.dependencies,
    }
  })
}

export function extractAsaMatchFields(
  pairId: string,
  review: asaFgApi.AsaMigrationReview,
  matchValues: Record<string, string>,
): UnifiedMatchField[] {
  const fields: UnifiedMatchField[] = []
  const allDecisions = [
    ...(review.decisions?.decisions ?? []),
    ...(review.plan?.decisions ?? []),
  ]
  const availableContexts = review.plan?.scope?.available_contexts ?? []
  const needsContext = availableContexts.length > 0 && (
    allDecisions.some((d) => d.code === 'SOURCE_CONTEXT_REQUIRED')
    || (review.plan?.scope?.mode === 'multiple' && !review.plan?.scope?.selected_context)
  )
  if (needsContext && !matchValues.source_context?.trim()) {
    fields.push({
      key: 'source_context',
      label: 'ASA Security Context',
      value: matchValues.source_context ?? '',
      choices: availableContexts,
      groupKind: 'global',
      fieldRole: 'value',
    })
  }

  const seenIfaces = new Set<string>()
  for (const dec of allDecisions) {
    if (dec.code !== 'MISSING_INTERFACE_MAPPING') continue
    const ref = (dec.source_reference || '').trim()
    if (!ref || seenIfaces.has(ref)) continue
    seenIfaces.add(ref)
    const ifKey = `interface_mapping.${ref}`
    if (!matchValues[ifKey]?.trim()) {
      fields.push({
        key: ifKey,
        label: ref,
        scope: dec.source_context ?? undefined,
        value: matchValues[ifKey] ?? '',
        placeholder: pairId === 'cisco_asa_to_palo_alto' ? 'e.g. ethernet1/1' : 'e.g. port1',
        groupKind: 'mapping',
        sourceName: ref,
        fieldRole: 'target_interface',
      })
    }
    if (pairId === 'cisco_asa_to_palo_alto') {
      const zoneKey = `zone_mapping.${ref}`
      if (!matchValues[zoneKey]?.trim()) {
        fields.push({
          key: zoneKey,
          label: ref,
          scope: dec.source_context ?? undefined,
          value: matchValues[zoneKey] ?? '',
          placeholder: 'e.g. trust',
          groupKind: 'mapping',
          sourceName: ref,
          fieldRole: 'target_zone',
        })
      }
    }
  }
  return fields
}

export function createAsaReviewAdapter(
  api: typeof asaFgApi | typeof asaPaApi,
  ext: 'conf' | 'set',
): MigrationAdapter {
  return {
    async prepare({ pairId, meta, source, matchValues, targetSource }) {
      const options = buildAsaPairOptions(pairId, matchValues)
      const result = await api.review(source, options, targetSource)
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
        raw: { ...result, _requestedOptions: options, _source: source, _targetSource: targetSource },
      }
    },

    async execute({ pairId, meta, source, prepared, matchValues, targetSource }) {
      const options = buildAsaPairOptions(pairId, matchValues)
      const prior = prepared.raw as Awaited<ReturnType<typeof api.review>> & { _requestedOptions?: unknown; _source?: unknown; _targetSource?: unknown }
      const review = prior?._source === source && prior._targetSource === targetSource && JSON.stringify(prior._requestedOptions) === JSON.stringify(options)
        ? prior : await api.review(source, options, targetSource)
      const items = normalizeAsaPlanItems(review.plan?.items ?? [])
      const summary = summarizePlanItems(items)
      const planStatus = review.deployment_ready ? 'READY' : (summary.convertedTotal > 0 ? 'PARTIAL' : 'BLOCKED')
      const status = resolveSimpleStatus(planStatus, summary.convertedTotal, summary.excludedCount)
      const commands = review.deployable_commands?.length ? review.deployable_commands : (review.candidate_commands ?? [])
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
          { id: 'commands', label: `Download .${ext}`, filename: primaryFilename, primary: true, download: (asBlob) => api.download(source, options, 'commands', targetSource, asBlob) },
          { id: 'bundle', label: 'Download bundle (.zip)', filename: `migration_${pairId}.zip`, download: (asBlob) => api.download(source, options, 'bundle', targetSource, asBlob) },
        ],
      }
    },
  }
}
