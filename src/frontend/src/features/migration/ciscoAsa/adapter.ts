import { type MigrationAdapter, type PlanItemLike, type UnifiedMatchField } from '../adapters/contracts'
import {
  matchesSelectedCategory,
  resolveSimpleStatus,
  statusLabelFor,
  summarizePlanItems,
  summarizePreparedScope,
} from '../adapters/normalization'
import * as api from './migrationApi'
import type { AsaDraft, AsaRow } from './migrationApi'

function buildAsaOptions(pairId: string, matchValues: Record<string, string>) {
  const interfaceMapping: Record<string, string> = {}
  const zoneMapping: Record<string, string> = {}
  for (const [key, raw] of Object.entries(matchValues)) {
    const value = raw.trim()
    if (!value) continue
    if (key.startsWith('interface_mapping.')) {
      interfaceMapping[key.slice('interface_mapping.'.length)] = value
    } else if (key.startsWith('zone_mapping.')) {
      zoneMapping[key.slice('zone_mapping.'.length)] = value
    }
  }
  const sourceContext = matchValues.source_context?.trim()
  const options: Record<string, unknown> =
    pairId === 'cisco_asa_to_palo_alto'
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
  if (sourceContext) options.source_context = sourceContext
  return {
    options,
    planning_scope: matchValues.__planning_scope || 'full',
  }
}

function toPlanItemLike(row: AsaRow): PlanItemLike {
  return {
    key: row.key,
    item_key: row.item_id,
    family: row.family,
    render_disposition: row.render_disposition,
    source_name: row.source_references.join(', ') || row.target_name || row.item_id,
    target_name: row.target_name ?? null,
    source_scope: row.source_context ?? null,
    target_scope: row.target_scope,
    dependencies: row.dependencies,
    blockers: row.blockers,
    reasons: row.reasons,
    warnings: row.warnings,
  }
}

function extractFields(pairId: string, draft: AsaDraft, matchValues: Record<string, string>): UnifiedMatchField[] {
  const fields: UnifiedMatchField[] = []
  if (draft.available_contexts.length > 0) {
    const needsContext =
      draft.decisions.some((d) => d.code === 'SOURCE_CONTEXT_REQUIRED') ||
      (draft.source_mode === 'multiple' && !draft.selected_context)
    if (needsContext || matchValues.source_context) {
      fields.push({
        key: 'source_context',
        label: 'ASA Source Context',
        value: matchValues.source_context ?? draft.selected_context ?? '',
        choices: draft.available_contexts,
        required: true,
        autoSuggest: false,
        groupKind: 'global',
        fieldRole: 'value',
      })
    }
  }
  if (pairId === 'cisco_asa_to_palo_alto') {
    fields.push({
      key: 'target_vsys',
      label: 'Target VSYS',
      value: matchValues.target_vsys ?? 'vsys1',
      required: true,
      autoFilled: !matchValues.target_vsys,
      groupKind: 'global',
      fieldRole: 'value',
    })
    fields.push({
      key: 'virtual_router',
      label: 'Virtual Router',
      value: matchValues.virtual_router ?? 'default',
      required: true,
      autoFilled: !matchValues.virtual_router,
      groupKind: 'global',
      fieldRole: 'value',
    })
  } else {
    fields.push({
      key: 'target_vdom',
      label: 'Target VDOM',
      value: matchValues.target_vdom ?? 'root',
      required: true,
      autoFilled: !matchValues.target_vdom,
      groupKind: 'global',
      fieldRole: 'value',
    })
  }
  const seen = new Set<string>()
  for (const iface of draft.suggestions?.interfaces ?? []) {
    const srcName = iface.nameif || iface.name
    if (!srcName || seen.has(srcName)) continue
    seen.add(srcName)
    const ifaceKey = `interface_mapping.${srcName}`
    fields.push({
      key: ifaceKey,
      label: `Interface ${srcName}`,
      sourceName: srcName,
      value: matchValues[ifaceKey] ?? '',
      required: false,
      autoSuggest: false,
      groupKind: 'mapping',
      fieldRole: 'target_interface',
    })
    if (pairId === 'cisco_asa_to_palo_alto') {
      const zoneKey = `zone_mapping.${srcName}`
      fields.push({
        key: zoneKey,
        label: `Zone ${srcName}`,
        sourceName: srcName,
        value: matchValues[zoneKey] ?? '',
        required: false,
        autoSuggest: false,
        groupKind: 'mapping',
        fieldRole: 'target_zone',
      })
    }
  }
  return fields
}

export function ciscoAsaAdapter(target: 'fortigate' | 'palo_alto'): MigrationAdapter {
  const pair = 'cisco_asa_to_' + target
  const extension = target === 'fortigate' ? 'conf' : 'set'
  const filename = target === 'fortigate' ? 'fortigate_config' : 'palo_alto_config'
  return {
    async prepare({ pairId, meta, source, matchValues }) {
      const inputs = buildAsaOptions(pairId, matchValues)
      const { draft } = await api.prepare(pair, source, inputs)
      const fields = extractFields(pairId, draft, matchValues)
      const items = draft.configuration.map(toPlanItemLike)
      const readyCount = draft.configuration.filter(
        (row) => ['CREATE', 'CONFIGURE'].includes(row.render_disposition) && !row.blockers.length,
      ).length
      return {
        pairId,
        targetLabel: meta.targetLabel,
        fields,
        preparedValues: Object.fromEntries(fields.filter((f) => f.value).map((f) => [f.key, f.value])),
        scopeFamilies: summarizePreparedScope(items),
        readyCount,
        manualCount: 0,
        blockedCount: draft.configuration.length - readyCount,
        totalCount: draft.configuration.length,
        raw: { draft, inputs },
      }
    },
    async execute({ pairId, meta, source, prepared, selectedCategories }) {
      const { draft, inputs } = prepared.raw as { draft: AsaDraft; inputs: Record<string, unknown> }
      const planItems = draft.configuration.map(toPlanItemLike)
      const roots = draft.configuration
        .filter(
          (row) =>
            ['CREATE', 'CONFIGURE'].includes(row.render_disposition) &&
            !row.blockers.length &&
            matchesSelectedCategory(toPlanItemLike(row), selectedCategories),
        )
        .map((row) => row.key)
      const isBlocked = draft.scope_blocked || draft.findings.some((f) => f.blocking)
      if (!roots.length || isBlocked) {
        if (selectedCategories !== undefined) {
          throw new Error('Selected categories contain no ready items')
        }
        const status = isBlocked ? 'BLOCKED' : 'NO_CHANGES'
        return {
          pairId,
          targetLabel: meta.targetLabel,
          status,
          statusLabel: statusLabelFor(status),
          ...summarizePlanItems(planItems),
          commandCount: 0,
          commandPreview: '',
          downloads: [],
        }
      }
      const selected = api.selection(draft.configuration, roots)
      const selectedSet = new Set(selected)
      const { artifact } = await api.generate(pair, source, inputs, draft.digest, selected)
      const artifactItems = draft.configuration.map((row) =>
        selectedSet.has(row.key)
          ? toPlanItemLike(row)
          : { ...toPlanItemLike(row), render_disposition: 'OMIT' },
      )
      const summary = summarizePlanItems(artifactItems)
      const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
      const suffix = status === 'PARTIAL' || artifact.is_partial ? '_PARTIAL' : ''
      const downloadArtifact = artifact._browser_ref ? { _browser_ref: artifact._browser_ref } : artifact
      return {
        pairId,
        targetLabel: meta.targetLabel,
        status,
        statusLabel: statusLabelFor(status),
        ...summary,
        commandCount: artifact.command_count,
        commandPreview: artifact.commands.join('\n') + (artifact.commands.length ? '\n' : ''),
        expiresAt: artifact.expires_at,
        downloads: artifact.command_count
          ? [
              {
                id: 'commands',
                label: `Download .${extension}`,
                filename: `${filename}${suffix}.${extension}`,
                primary: true,
                download: (asBlob) => api.download(pair, source, downloadArtifact, 'commands', asBlob),
              },
              {
                id: 'bundle',
                label: 'Download bundle (.zip)',
                filename: `migration_${pair}${suffix}.zip`,
                download: (asBlob) => api.download(pair, source, downloadArtifact, 'bundle', asBlob),
              },
            ]
          : [],
      }
    },
  }
}

export const ciscoAsaToFortigateAdapter = ciscoAsaAdapter('fortigate')
export const ciscoAsaToPaloAltoAdapter = ciscoAsaAdapter('palo_alto')
