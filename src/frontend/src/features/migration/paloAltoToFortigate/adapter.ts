import { PA_FG_DEFAULT_OPTIONS, type MigrationAdapter, type UnifiedMatchField } from '../adapters/contracts'
import {
  buildCommandTextConversionResult,
  buildOptionsFromValues,
  detectFieldRole,
  isMappingField,
  matchesSelectedCategory,
  resolveSimpleStatus,
  sourceNameFromKey,
  statusLabelFor,
  summarizePlanItems,
  summarizePreparedScope,
} from '../adapters/normalization'
import * as paFgApi from './migrationApi'

export const paloAltoToFortigateAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues, targetSource }) {
    const baseOptions = buildOptionsFromValues(PA_FG_DEFAULT_OPTIONS, matchValues)
    const result = await paFgApi.prepare(source, baseOptions, targetSource)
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
  },

  async execute({ pairId, meta, source, prepared, matchValues, targetSource, selectedCategories }) {
    const review = prepared.raw as Awaited<ReturnType<typeof paFgApi.prepare>>
    const options = buildOptionsFromValues(PA_FG_DEFAULT_OPTIONS, matchValues) as Parameters<typeof paFgApi.approve>[1]
    const eligibleKeys = review.draft.configuration
      .filter((r) => ['CREATE', 'REUSE'].includes(r.render_disposition) && !r.blocking_reasons.length && matchesSelectedCategory(r, selectedCategories))
      .map((r) => r.key)
    if (eligibleKeys.length === 0) {
      if (selectedCategories !== undefined) throw new Error('Selected categories contain no ready items')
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
    const { approval } = await paFgApi.approve(source, options, targetSource ?? null, review.draft, eligible)
    const { artifact } = await paFgApi.build(source, options, targetSource ?? null, approval)
    return buildCommandTextConversionResult(
      pairId,
      meta.targetLabel,
      artifact.report,
      artifact.command_count,
      artifact.commands.join('\n'),
      [
        { id: 'commands', label: 'Download .conf', filename: 'fortigate_config.conf', primary: true, download: (asBlob) => paFgApi.download(source, artifact, 'commands', asBlob) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_fortigate.zip', download: (asBlob) => paFgApi.download(source, artifact, 'bundle', asBlob) },
      ],
      artifact,
    )
  },
}
