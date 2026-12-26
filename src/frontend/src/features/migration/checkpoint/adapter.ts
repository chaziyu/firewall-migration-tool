import { type MigrationAdapter, type UnifiedMatchField } from '../adapters/contracts'
import {
  detectFieldRole, matchesSelectedCategory, resolveSimpleStatus, statusLabelFor, summarizePlanItems, summarizePreparedScope,
} from '../adapters/normalization'
import * as api from './migrationApi'
import type { CheckpointDraft } from './migrationApi'

function inputsFor(values: Record<string, string>) {
  const options: Record<string, unknown> = {}
  const interfaces: Record<string, string> = {}
  const zones: Record<string, string> = {}
  const scalar = new Set(['source_domain', 'source_gateway', 'gaia_gateway', 'policy_package', 'access_layer',
    'target_vdom', 'target_vsys', 'virtual_router', 'target_version'])
  for (const [key, raw] of Object.entries(values)) {
    const value = raw.trim()
    if (!value) continue
    if (scalar.has(key)) options[key] = value
    else if (key.startsWith('interfaces:')) interfaces[key.slice(11)] = value
    else if (key.startsWith('zones:')) zones[key.slice(6)] = value
  }
  if (Object.keys(interfaces).length) options.interface_mapping = interfaces
  if (Object.keys(zones).length) options.zone_mapping = zones
  return { options, planning_scope: values.__planning_scope || 'full' }
}

export function checkpointAdapter(target: 'fortigate' | 'palo_alto'): MigrationAdapter {
  const pair = 'checkpoint_to_' + target
  const extension = target === 'fortigate' ? 'conf' : 'set'
  const filename = target === 'fortigate' ? 'fortigate_config' : 'palo_alto_config'
  return {
    async prepare({ pairId, meta, source, matchValues }) {
      const inputs = inputsFor(matchValues)
      const { draft } = await api.prepare(pair, source, inputs)
      const fields: UnifiedMatchField[] = draft.decisions.map(row => {
        const mapping = row.target_field === 'interfaces' || row.target_field === 'zones'
        const value = matchValues[row.key] ?? String(row.value ?? '')
        return { key: row.key, label: row.label, value, choices: row.choices,
          required: !['source_domain', 'policy_package', 'access_layer', 'source_gateway', 'gaia_gateway'].includes(row.key) || Boolean(row.choices?.length),
          autoFilled: !matchValues[row.key] && Boolean(value), groupKind: mapping ? 'mapping' : 'global',
          sourceName: row.source_name, fieldRole: detectFieldRole(row.key, mapping ? (row.target_field === 'zones' ? 'target_zone' : 'target_interface') : row.target_field, row.label) }
      })
      const readyCount = draft.configuration.filter(row => ['CREATE', 'CONFIGURE'].includes(row.render_disposition) && !row.blockers.length).length
      return { pairId, targetLabel: meta.targetLabel, fields,
        preparedValues: Object.fromEntries(fields.filter(row => row.value).map(row => [row.key, row.value])),
        scopeFamilies: summarizePreparedScope(draft.configuration), readyCount, manualCount: 0,
        blockedCount: draft.configuration.length - readyCount, totalCount: draft.configuration.length,
        raw: { draft, inputs } }
    },
    async execute({ pairId, meta, source, prepared, selectedCategories }) {
      const { draft, inputs } = prepared.raw as { draft: CheckpointDraft; inputs: Record<string, unknown> }
      const roots = draft.configuration.filter(row => ['CREATE', 'CONFIGURE'].includes(row.render_disposition)
        && !row.blockers.length && matchesSelectedCategory(row, selectedCategories)).map(row => row.key)
      const isBlocked = draft.findings.some(row => row.blocking)
      if (!roots.length || isBlocked) {
        if (selectedCategories !== undefined) throw new Error('Selected categories contain no ready items')
        const summary = summarizePlanItems(draft.configuration)
        const status = isBlocked || summary.excludedCount > 0 ? 'BLOCKED' : 'NO_CHANGES'
        return { pairId, targetLabel: meta.targetLabel, status, statusLabel: statusLabelFor(status),
          ...summary, commandCount: 0, commandPreview: '', downloads: [] }
      }
      const selected = api.selection(draft.configuration, roots)
      const { artifact } = await api.generate(pair, source, inputs, draft.digest, selected)
      const summary = summarizePlanItems(artifact.report.items)
      const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
      const suffix = status === 'PARTIAL' ? '_PARTIAL' : ''
      const downloadArtifact = artifact._browser_ref ? { _browser_ref: artifact._browser_ref } : artifact
      return { pairId, targetLabel: meta.targetLabel, status, statusLabel: statusLabelFor(status), ...summary,
        commandCount: artifact.command_count, commandPreview: artifact.commands.join('\n') + (artifact.commands.length ? '\n' : ''), expiresAt: artifact.expires_at,
        downloads: [
          { id: 'commands', label: `Download .${extension}`, filename: `${filename}${suffix}.${extension}`, primary: true,
            download: (asBlob) => api.download(pair, source, downloadArtifact, 'commands', asBlob) },
          { id: 'bundle', label: 'Download bundle (.zip)', filename: `migration_${pair}${suffix}.zip`,
            download: (asBlob) => api.download(pair, source, downloadArtifact, 'bundle', asBlob) },
        ] }
    },
  }
}
