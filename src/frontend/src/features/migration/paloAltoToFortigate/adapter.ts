import { type MigrationAdapter, type UnifiedMatchField } from '../adapters/contracts'
import {
  detectFieldRole, matchesSelectedCategory, resolveSimpleStatus, statusLabelFor, summarizePlanItems, summarizePreparedScope,
} from '../adapters/normalization'
import * as api from './migrationApi'
import type { FortiGateDraft } from './types'

function inputsFor(values: Record<string, string>) {
  const options: Record<string, unknown> = {}
  const maps: Record<string, Record<string, string | number | Record<string, string>>> = {
    interfaces: {}, zones: {}, routers: {}, security_profiles: {}, policy_settings: {},
  }
  for (const [key, raw] of Object.entries(values)) {
    const value = raw.trim()
    if (!value || key === '__planning_scope') continue
    if (key === 'source_scope' || key === 'vdom') options[key] = value
    else if (key.startsWith('policy:')) {
      const last = key.lastIndexOf(':')
      const owner = key.slice(7, last)
      const field = key.slice(last + 1)
      const settings = (maps.policy_settings[owner] ?? {}) as Record<string, string>
      settings[field] = value
      maps.policy_settings[owner] = settings
    } else {
      const colon = key.indexOf(':')
      const group = key.slice(0, colon)
      if (colon > 0 && group in maps && group !== 'policy_settings') {
        maps[group][key.slice(colon + 1)] = group === 'routers' ? Number(value) : value
      }
    }
  }
  for (const [key, value] of Object.entries(maps)) if (Object.keys(value).length) options[key] = value
  return { options, planning_scope: values.__planning_scope || 'full' }
}

export const paloAltoToFortigateAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues }) {
    const inputs = inputsFor(matchValues)
    const { draft } = await api.prepare(source, inputs)
    const fields: UnifiedMatchField[] = draft.decisions.map(row => {
      const role = detectFieldRole(row.key, undefined, row.label)
      const mapping = /^(interfaces|zones|routers|security_profiles|policy):/.test(row.key)
      const value = matchValues[row.key] ?? String(row.value ?? '')
      return {
        key: row.key, label: row.label, value, choices: row.choices,
        autoFilled: !matchValues[row.key] && Boolean(value),
        groupKind: mapping ? 'mapping' : 'global',
        sourceName: mapping ? row.key.slice(row.key.indexOf(':') + 1) : undefined, fieldRole: role,
      }
    })
    const items = draft.configuration
    const readyCount = items.filter(row => ['CREATE', 'CONFIGURE', 'REUSE'].includes(row.render_disposition) && !row.blocking_reasons.length).length
    const manualCount = items.filter(row => row.family === 'manual' || row.family === 'inactive_nat').length
    return {
      pairId, targetLabel: meta.targetLabel, fields,
      preparedValues: Object.fromEntries(fields.filter(row => row.value).map(row => [row.key, row.value])),
      scopeFamilies: summarizePreparedScope(items), readyCount, manualCount,
      blockedCount: items.length - readyCount - manualCount, totalCount: items.length,
      raw: { draft, inputs },
    }
  },
  async execute({ pairId, meta, source, prepared, selectedCategories }) {
    const { draft, inputs } = prepared.raw as { draft: FortiGateDraft; inputs: Record<string, unknown> }
    const roots = draft.configuration.filter(row =>
      ['CREATE', 'CONFIGURE', 'REUSE'].includes(row.render_disposition) && !row.blocking_reasons.length &&
      matchesSelectedCategory(row, selectedCategories)).map(row => row.key)
    if (!roots.length) {
      if (selectedCategories !== undefined) throw new Error('Selected categories contain no ready items')
      const summary = summarizePlanItems(draft.configuration)
      const status = summary.excludedCount > 0 || Boolean(draft.findings?.length) ? 'BLOCKED' : 'NO_CHANGES'
      return { pairId, targetLabel: meta.targetLabel, status, statusLabel: statusLabelFor(status),
        ...summary, commandCount: 0, commandPreview: '', downloads: [] }
    }
    const selected = api.selection(draft.configuration, roots)
    const { artifact } = await api.generate(source, inputs, draft.digest, selected)
    const summary = summarizePlanItems(artifact.report.items)
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    const suffix = status === 'PARTIAL' ? '_PARTIAL' : ''
    const downloadArtifact = artifact._browser_ref ? { _browser_ref: artifact._browser_ref } : artifact
    return {
      pairId, targetLabel: meta.targetLabel, status, statusLabel: statusLabelFor(status), ...summary,
      commandCount: artifact.command_count, commandPreview: artifact.commands.join('\n'), expiresAt: artifact.expires_at,
      downloads: [
        { id: 'commands', label: 'Download .conf', filename: `fortigate_config${suffix}.conf`, primary: true, download: (asBlob) => api.download(source, downloadArtifact, 'commands', asBlob) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: `migration_palo_alto_to_fortigate${suffix}.zip`, download: (asBlob) => api.download(source, downloadArtifact, 'bundle', asBlob) },
      ],
    }
  },
}
