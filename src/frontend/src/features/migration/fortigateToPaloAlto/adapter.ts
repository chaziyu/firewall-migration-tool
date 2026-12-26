import { migrationArtifactExpiry } from '../adapters/normalization'
import { postMigrationJson } from '../../../api/client'
import type { MigrationAdapter, UnifiedMatchField } from '../adapters/contracts'
import {
  detectFieldRole,
  coverageReviewRows,
  isMappingField,
  matchesSelectedCategory,
  resolveSimpleStatus,
  statusLabelFor,
  summarizePlanItems,
  summarizePreparedScope,
} from '../adapters/normalization'
import { buildPlan, downloadBundle, downloadCommands } from '../migrationApi'
import { draftDependencies, draftRowKey, readyConfigurationKeys, readyDecisionKeys } from '../reviewDrafts'
import type { DecisionDocument, ReviewData } from '../reviewTypes'
import type { DraftRow, MigrationDraft } from '../types'

export const fortigateToPaloAltoAdapter: MigrationAdapter = {
  async prepare({ pairId, meta, source, matchValues }) {
    const overrides = Object.fromEntries(
      Object.entries(matchValues)
        .filter(([key, value]) => key !== '__planning_scope' && value.trim())
        .map(([key, value]) => [key, value.trim()]),
    )
    const result = await postMigrationJson<ReviewData & { draft: MigrationDraft }>('/api/migration/design/prepare', source, {
      workflow_mode: 'OFFLINE_EXPORT',
      workspace_review: true,
      ...(matchValues.__planning_scope === 'services' ? { conversion_settings: { planning_scope: 'services' } } : {}),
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
      preparedValues: Object.fromEntries(result.draft.decisions
        .filter(row => row.status === 'READY' && row.decision_key && row.proposed_value)
        .map(row => [row.decision_key!, row.proposed_value!])),
      scopeFamilies: summarizePreparedScope(result.draft.configuration),
      readyCount,
      blockedCount,
      manualCount,
      totalCount: result.draft.configuration.length,
      raw: result,
    }
  },

  async execute({ pairId, meta, source, prepared, selectedCategories }) {
    const review = prepared.raw as ReviewData & { draft: MigrationDraft }
    const rows: DraftRow[] = [...review.draft.decisions, ...review.draft.configuration]
    const ready = new Set(readyConfigurationKeys(rows, []))
    const roots = selectedCategories === undefined ? [...ready, ...readyDecisionKeys(rows, [])] :
      review.draft.configuration.filter((row) => ready.has(draftRowKey(row)) && matchesSelectedCategory(row, selectedCategories)).map(draftRowKey)
    if (selectedCategories !== undefined && roots.length === 0) throw new Error('Selected categories contain no ready items')
    const selectedGroups = draftDependencies(rows, roots, [])
    const approved = await postMigrationJson<{ decision_document: DecisionDocument }>('/api/migration/design/approve', source, {
      workflow_mode: 'OFFLINE_EXPORT',
      workspace_review: true,
      decision_document: { ...(review.decision_document ?? {}), decisions: review.decisions.decisions },
      draft: review.draft,
      draft_digest: review.draft.digest,
      draft_overrides: review.draft.context.overrides,
      selected_groups: selectedGroups,
      service_name_overrides: review.draft.context.service_names ?? {},
      conversion_settings: review.draft.context.conversion_settings ?? {},
    })
    const artifact = await buildPlan(source, approved.decision_document, undefined, undefined, 'offline')
    const configByItemKey = new Map<string, Record<string, unknown>>()
    for (const row of review.draft.configuration) {
      if (row.item_key && row.configuration) {
        configByItemKey.set(row.item_key, row.configuration)
      }
    }
    const summary = summarizePlanItems([...((artifact.report.items ?? []) as Parameters<typeof summarizePlanItems>[0]), ...coverageReviewRows(artifact.report.coverage as { unplanned?: Parameters<typeof summarizePlanItems>[0] } | undefined)], configByItemKey)
    const status = resolveSimpleStatus(artifact.plan_status, summary.convertedTotal, summary.excludedCount)
    const partialSuffix = status === 'PARTIAL' ? '_PARTIAL' : ''
    // Downloads retain only the worker reference in browser mode, not the
    // unneeded raw report/command arrays captured by the download closures.
    const downloadArtifact = artifact.artifact._browser_ref ? { artifact: { _browser_ref: artifact.artifact._browser_ref } } : artifact
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.artifact.command_count,
      commandPreview: artifact.artifact.commands.join('\n'),
      expiresAt: migrationArtifactExpiry(artifact.artifact),
      downloads: [
        { id: 'commands', label: 'Download .set', filename: `palo_alto_config${partialSuffix}.set`, primary: true, download: () => downloadCommands(downloadArtifact) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: `migration_fortigate_to_palo_alto${partialSuffix}.zip`, download: () => downloadBundle(downloadArtifact, source) },
      ],
    }
  },
}
