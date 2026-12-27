import { useMemo, useState } from 'react'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { StatusText, type StatusTone } from '../../../components/common/StatusText'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { TabBar } from '../../../components/templates/TabBar'
import type { ConversionDiagnostic, ConversionItem, ConversionMappingField } from '../types'
import { conversionLabel, evidenceRows, type EvidenceRow, type EvidenceRowStatus } from '../presentation'
import { MappingEditor } from './MappingEditor'
import styles from '../ConversionWorkspace.module.css'

const STATUS_LABELS: Record<EvidenceRowStatus, string> = {
  converted: 'Converted', needs_input: 'Needs input', blocked: 'Blocked', excluded: 'Excluded',
  resolved: 'Resolved', unresolved: 'Unresolved', warning: 'Warning', error: 'Error',
}
const STATUS_TONES: Record<EvidenceRowStatus, StatusTone> = {
  converted: 'neutral', needs_input: 'warn', blocked: 'deny', excluded: 'muted',
  resolved: 'neutral', unresolved: 'muted', warning: 'warn', error: 'deny',
}
const COLUMNS: DataTableColumn<EvidenceRow>[] = [
  { key: 'source_name', label: 'Name', widthPx: 220, cellText: row => row.source_name },
  { key: 'source_kind', label: 'Type', widthPx: 130, cellText: row => row.source_kind === 'ipsec_phase1' ? 'IPsec VPN' : row.source_kind === 'ipsec_phase2' ? 'IPsec Phase 2' : row.source_kind === 'ipsec_policy_phase1' ? 'Policy-based VPN' : row.source_kind === 'ipsec_policy_phase2' ? 'Policy-based Phase 2' : conversionLabel(row.source_kind || row.family) },
  { key: 'source_scope', label: 'Scope', widthPx: 110, cellText: row => row.source_scope || '—' },
  { key: 'target_name', label: 'Target', widthPx: 220, cellText: row => row.target_name || '—' },
  { key: 'status', label: 'Status', widthPx: 130, cellText: row => STATUS_LABELS[row.status],
    renderCell: row => <StatusText tone={STATUS_TONES[row.status]}>
      {row.family === 'vpn' && row.status === 'needs_input' ? 'Action required' : STATUS_LABELS[row.status]}
    </StatusText> },
]

const EMPTY_MAPPINGS: ConversionMappingField[] = []
const EMPTY_DIAGNOSTICS: ConversionDiagnostic[] = []

function mappingEvidence(field: ConversionMappingField) {
  const value = field.value === null || field.value === undefined || field.value === '' ? 'Unresolved' : String(field.value)
  return `${field.label}: ${value}${field.provenance ? ' (' + conversionLabel(field.provenance) + ')' : ''}`
}

function evidenceText(row: EvidenceRow) {
  return [row.reason, ...row.findings.map(f => f.message), ...row.mappings.map(mappingEvidence),
    ...((row.details ?? []).map(detail => detail.label + ': ' + detail.value))].filter(Boolean).join(' · ')
}

interface EvidenceProps {
  mappings?: ConversionMappingField[]
  diagnostics?: ConversionDiagnostic[]
  busy?: boolean
  draft?: Record<string, unknown>
  onDraftChange?: (draft: Record<string, unknown>) => void
  onApply?: (changed: Record<string, unknown>) => Promise<boolean>
}

export function ConversionResults({ items, mappings = EMPTY_MAPPINGS, diagnostics = EMPTY_DIAGNOSTICS,
  busy = false, draft = {}, onDraftChange, onApply }: { items: ConversionItem[] } & EvidenceProps) {
  const inventory = useMemo(() => evidenceRows(items, mappings, diagnostics), [items, mappings, diagnostics])
  const columns: DataTableColumn<EvidenceRow>[] = [...COLUMNS, {
    key: 'reason', label: 'Evidence', widthPx: 360, cellText: row => evidenceText(row) || '—',
    renderCell: row => {
      const messages = [...new Set([row.reason, ...row.findings.map(f => f.message)].filter((value): value is string => !!value))]
      const first = row.reason || (row.findings[0] ? (row.rowKind === 'finding' ? '' : conversionLabel(row.findings[0].severity) + ': ') + row.findings[0].message : messages[0]) || (row.mappings.length ? mappingEvidence(row.mappings[0]) : row.details?.[0]?.value)
      if (!first && !row.dependencies.length) return '—'
      const editable = row.mappings.length > 0 && onDraftChange && onApply
      const expandable = !!(editable || row.mappings.length || row.details?.length || row.dependencies.length ||
        messages.length > 1 || (first && first.length > 110))
      if (!expandable) return first
      return <details className={styles.evidence}>
        <summary>{first ? first.length > 110 ? first.slice(0, 107) + '…' : first : 'Dependencies'}
          {editable && <span className={styles.muted}> · Edit mapping</span>}</summary>
        {messages.length > 0 && <div>{messages.map(message => <p key={message}>{message}</p>)}</div>}
        {row.mappings.length > 0 && <ul>{row.mappings.map(field => <li key={field.key}>{mappingEvidence(field)}</li>)}</ul>}
        {row.details?.length ? <dl>{row.details.map((detail, index) =>
          <div key={`${detail.label}-${index}`}><dt>{detail.label}</dt><dd>{detail.value}</dd></div>)}</dl> : null}
        {row.dependencies.length > 0 && <p>Dependencies: {row.dependencies.join(', ')}</p>}
        {editable && <MappingEditor mappings={row.mappings} busy={busy} draft={draft} onDraftChange={onDraftChange} onApply={onApply}/>}
      </details>
    },
  }]
  const [family, setFamily] = useState('')
  const [status, setStatus] = useState<EvidenceRowStatus | 'all' | 'attention'>('all')
  const [query, setQuery] = useState('')
  const groups = useMemo(() => {
    const counts = new Map<string, number>()
    for (const item of inventory) counts.set(item.family, (counts.get(item.family) ?? 0) + 1)
    return [...counts].map(([id, count]) => ({ id, label: conversionLabel(id), count }))
  }, [inventory])
  const active = groups.some(group => group.id === family) ? family : groups[0]?.id ?? ''
  const familyItems = useMemo(() => inventory.filter(item => item.family === active), [inventory, active])
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return familyItems.filter(item => (status === 'all' || item.status === status ||
      (status === 'attention' && (item.status === 'blocked' || item.status === 'needs_input' ||
        item.findings.length > 0 || item.mappings.some(field => field.required && field.status !== 'resolved')))) &&
      (!needle || [item.source_name, item.target_name, item.source_kind, item.source_scope, evidenceText(item)].some(value => value.toLowerCase().includes(needle))))
  }, [familyItems, query, status])
  return <>
    {groups.length > 1 && <TabBar compact ariaLabel="Configuration families" tabs={groups} activeId={active} onChange={setFamily} />}
    <FilterToolbar query={query} onQueryChange={setQuery} placeholder="Filter configuration…" filters={
      <select aria-label="Conversion status" className="ui-compact-select" value={status} onChange={event => setStatus(event.target.value as typeof status)}>
        <option value="all">All statuses</option>
        <option value="attention">Needs attention</option>
        {(Object.keys(STATUS_LABELS) as EvidenceRowStatus[]).map(value => <option key={value} value={value}>{STATUS_LABELS[value]}</option>)}
      </select>
    }/>
    <DataTable rows={rows} columns={columns} rowKey={item => item.key} layout="fill" resizable tableClassName={styles.resultsTable}
      totalCount={familyItems.length} resetKey={active} ariaLabel="Converted configuration"
      emptyMessage={inventory.length ? 'No matching configuration.' : 'No conversion items are available.'} />
  </>
}
