import { auditSeverityTone } from './presentation/securityAudit'
import { useEffect, useMemo, useState } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { fetchPreviewSection } from '../source/sourceApi'
import type { SourcePreviewData } from '../source/types'
import { downloadCsvRows, fieldLabel, findingGroupKey, findingGroups, matchingSourceRows } from './presentation/columns'
import { asRecord, asRows, compactValue, reportSearchText, safeValue } from './reportFormatting'
import { validationTarget } from './validationTargets'
import { ReportTableLayout } from '../../components/templates/ReportTableLayout'
import { FilterToolbar } from '../../components/templates/FilterToolbar'
import { ToolbarDisclosure } from '../../components/templates/ToolbarDisclosure'
import { ReportDetails } from './ReportDetails'
import { reportExportName } from '../source/exportNames'

type Finding = Record<string, unknown>
export type ValidationTarget = { section: string; label: string; rows: unknown[] }

function isReferenceFinding(row: Finding) {
  return Boolean(row.reference_evidence) || String(row.category ?? '').toLowerCase() === 'references'
    || String(row.domain ?? '').toLowerCase().endsWith('-reference')
}

function text(value: unknown): string {
  if (value === null || value === undefined || value === '') return compactValue(value)
  if (Array.isArray(value)) return value.length ? value.map(text).join(', ') : '(empty list)'
  if (typeof value === 'object') return 'Structured details'
  return String(value)
}

export function ValidationSummary({ rows }: { rows: Finding[] }) {
  let errors = 0
  let warnings = 0
  let others = 0
  for (const row of rows) {
    const sev = String(row.severity).toLowerCase()
    if (sev === 'error') errors += 1
    else if (sev === 'warning') warnings += 1
    else others += 1
  }

  return (
    <section className="validation-summary" aria-label="Validation summary">
      <div className="validation-counts">
        <strong>{rows.length} {rows.length === 1 ? 'finding' : 'findings'}</strong>
        <span>{errors} {errors === 1 ? 'error' : 'errors'}</span>
        <span>{warnings} {warnings === 1 ? 'warning' : 'warnings'}</span>
        {others > 0 && <span>{others} informational / other</span>}
      </div>
    </section>
  )
}

function ValidationFilters({ rows, groups, search, scope, severity, category, activeGroup, onSearch, onScope, onSeverity, onCategory, onGroupChange, onClear, onExport }: {
  rows: Finding[]
  groups: ReturnType<typeof findingGroups>
  search: string
  scope: string
  severity: string
  category: string
  activeGroup: string
  onSearch: (value: string) => void
  onScope: (value: string) => void
  onSeverity: (value: string) => void
  onCategory: (value: string) => void
  onGroupChange: (value: string) => void
  onClear: () => void
  onExport: () => void
}) {
  const scopes = useMemo(
    () => [...new Set(rows.map((row) => String(row.scope || row.vdom || '')).filter(Boolean))].sort(),
    [rows],
  )
  const activeFilterCount = Number(Boolean(severity)) + Number(Boolean(scope)) + Number(Boolean(activeGroup)) + Number(Boolean(category))
  return (
    <FilterToolbar
      query={search}
      onQueryChange={onSearch}
      placeholder="Search findings"
      filters={
        <ToolbarDisclosure label={activeFilterCount ? `Filters (${activeFilterCount})` : 'Filters'}>
          <label>
            Severity
            <select value={severity} onChange={(event) => onSeverity(event.target.value)}>
              <option value="">All severities</option>
              {[...new Set(['error', 'warning', ...rows.map((row) => String(row.severity ?? '').toLowerCase()).filter(Boolean)])].map((item) => (
                <option key={item} value={item}>{fieldLabel(item)}</option>
              ))}
            </select>
          </label>
          <label>
            Scope
            <select value={scope} onChange={(event) => onScope(event.target.value)}>
              <option value="">All scopes</option>
              {scopes.map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
          {rows.some(isReferenceFinding) && <label>
            Category
            <select value={category} onChange={event => onCategory(event.target.value)}>
              <option value="">All categories</option>
              <option value="references">References</option>
            </select>
          </label>}
          {groups.length > 1 && <label>
            Finding type
            <select aria-label="Finding type" value={activeGroup} onChange={event => onGroupChange(event.target.value)}>
              <option value="">All finding types</option>
              {groups.map(group => <option key={group.key} value={group.key}>{group.count} · {text(group.row.message || group.row.field || group.row.domain)}</option>)}
            </select>
          </label>}
          <button
            type="button"
            className="filter-clear"
            disabled={!search && !scope && !severity && !activeGroup && !category}
            onClick={onClear}
          >
            Clear filters
          </button>
        </ToolbarDisclosure>
      }
      actions={<button type="button" className="secondary-button button-compact fw-csv-btn" title="Export filtered findings to CSV" onClick={onExport}>CSV</button>}
    />
  )
}

export function ValidationTable({ rows, selected, onSelect, onNavigate, grouped }: {
  rows: Finding[]
  selected: Finding | null
  onSelect: (row: Finding) => void
  onNavigate: (row: Finding) => void
  grouped: boolean
}) {
  const columns: DataTableColumn<Finding>[] = [
    { key: 'severity', label: 'Severity', widthPx: 100, cellText: row => fieldLabel(String(row.severity ?? 'issue')), renderCell: (row, _, text) => <span className={`inventory-tone-${auditSeverityTone(row.severity)}`}>{text}</span> },
    { key: 'domain', label: 'Area', widthPx: 145, cellText: row => fieldLabel(String(row.domain ?? '')) },
    { key: 'object_name', label: 'Object', widthPx: 230, cellText: row => text(row.object_name),
      customIdentityCell: true,
      renderCell: row => row.object_name != null && validationTarget(row) != null
        ? <button type="button" className="table-cell-action" aria-label={`View object ${text(row.object_name)}`} onClick={event => { event.stopPropagation(); onNavigate(row) }}>{text(row.object_name)}</button>
        : text(row.object_name) },
  ]
  if (!grouped) columns.push({ key: 'message', label: 'Finding', widthPx: 550, cellText: row => text(row.message), cellTitle: row => text(row.message) })
  return <DataTable layout="fill" rows={rows} columns={columns} rowKey={(row, index) => `${row.code ?? ''}-${row.object_name ?? ''}-${index}`}
    selectedRow={selected} onRowClick={onSelect} resizable ariaLabel="Configuration findings"
    wrapClassName="report-table-wrap" tableClassName="report-table fw-table"
    emptyMessage="No findings match the current filters." />
}

export function ValidationReport({ data, reportScope, onReportScope, active }: {
  data: SourcePreviewData
  reportScope: string
  onReportScope: (scope: string) => void
  active: boolean
}) {
  const sections = asRecord(data.sections)
  const allRows = useMemo(() => asRows(sections.validation), [sections.validation])
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('')
  const [category, setCategory] = useState('')
  const [activeGroup, setActiveGroup] = useState('')
  const [selected, setSelected] = useState<Finding | null>(null)
  const [target, setTarget] = useState<ValidationTarget | null>(null)
  const [requested, setRequested] = useState<Finding | null>(null)
  const [loadError, setLoadError] = useState(false)
  useEffect(() => {
    const vendor = data.vendor
    if (!requested || requested !== selected || !data.source_evidence || !allRows.includes(requested) || !vendor) return
    const route = validationTarget(requested)
    if (!route || !data.deferred_sections?.[route[0]]) return
    const controller = new AbortController()
    void fetchPreviewSection(vendor, data.source_evidence, route[0], { signal: controller.signal }).then(result => {
      if (controller.signal.aborted) return
      setTarget({ section: route[0], label: route[1], rows: matchingSourceRows(result.rows, requested).map(row => safeValue(row)) })
      setRequested(null)
    }).catch(() => {
      if (!controller.signal.aborted) { setLoadError(true); setRequested(null) }
    })
    return () => controller.abort()
  }, [requested, selected, data.vendor, data.source_evidence, data.deferred_sections, allRows])
  const scopes = useMemo(() => [...new Set(allRows.map((row) => String(row.scope || row.vdom || '')).filter(Boolean))], [allRows])
  const scope = scopes.includes(reportScope) ? reportScope : ''
  const [requestedScope, setRequestedScope] = useState(reportScope)
  if (requestedScope !== reportScope) { setRequestedScope(reportScope); setSelected(null); setTarget(null) }

  const matchingRows = useMemo(() => {
    const query = search.toLowerCase()
    if (!query && !scope && !severity && !category) return allRows
    return allRows.filter((row) => {
      if (scope && (row.scope || row.vdom) !== scope) return false
      if (severity && String(row.severity || '').toLowerCase() !== severity) return false
      if (category === 'references' && !isReferenceFinding(row)) return false
      if (query) return reportSearchText(row).includes(query)
      return true
    })
  }, [allRows, scope, severity, category, search])
  const matchingGroups = useMemo(() => findingGroups(matchingRows), [matchingRows])
  const group = matchingGroups.find((item) => item.key === activeGroup)
  const filteredRows = useMemo(() => matchingRows.filter((row) => !activeGroup
    || findingGroupKey(row) === activeGroup), [matchingRows, activeGroup])

  function exportFindings() {
    const core = ['severity', 'domain', 'object_name', 'scope', 'message']
    const rows = filteredRows.map(row => ({ ...row, scope: row.scope ?? row.vdom }))
    const columns = [...new Set([...core, ...rows.flatMap(row => Object.keys(row))])]
    downloadCsvRows(columns, rows, reportExportName(data.source_evidence?.source_name, data.vendor, 'Config Findings', 'csv'),
      key => ({ severity: 'Severity', domain: 'Area', object_name: 'Object', scope: 'Scope', message: 'Finding' } as Record<string, string>)[key] ?? fieldLabel(key))
  }

  function clearFilters() {
    setSearch('')
    onReportScope('')
    setSeverity('')
    setCategory('')
    setActiveGroup('')
  }

  function navigateToObject(finding: Finding) {
    const route = validationTarget(finding)
    if (!route || finding.object_name == null) return
    const rows = matchingSourceRows(asRows(sections[route[0]]), finding)
    setSelected(finding)
    setLoadError(false)
    if (!rows.length && data.deferred_sections?.[route[0]] && data.source_evidence && data.vendor) {
      setRequested(finding)
      setTarget(null)
      return
    }
    setRequested(null)
    setTarget({ section: route[0], label: route[1], rows: rows.map((row) => safeValue(row)) })
  }

  return (
    <ReportTableLayout className="validation-report">
      <ValidationFilters rows={allRows} groups={matchingGroups} onGroupChange={(key) => { setActiveGroup(key); setSelected(null) }} onExport={exportFindings} search={search} scope={scope} severity={severity} category={category} onCategory={value => { setCategory(value); setActiveGroup(''); setSelected(null) }} activeGroup={group?.key ?? ''} onSearch={(value) => { setSearch(value); setActiveGroup(''); setSelected(null) }} onScope={(value) => { onReportScope(value); setActiveGroup(''); setSelected(null) }} onSeverity={(value) => { setSeverity(value); setActiveGroup(''); setSelected(null) }} onClear={() => { clearFilters(); setSelected(null) }} />
      <ValidationSummary rows={filteredRows} />
      {group && <p className="validation-group-explanation"><strong>{group.count} affected findings</strong> · {text(group.row.message)}</p>}
      <div className={`validation-workspace${selected && filteredRows.includes(selected) ? ' has-details' : ''}`}>
        <ValidationTable rows={filteredRows} selected={selected} grouped={!!group} onSelect={(row) => { setRequested(null); setLoadError(false); setSelected(row); setTarget(null) }} onNavigate={navigateToObject} />
        {active && selected && loadError && <p role="alert">Could not load the source object. Try View object again.</p>}
        {active && selected && requested === selected && <p role="status">Loading source object…</p>}
        {active && selected && filteredRows.includes(selected) && <ReportDetails finding row={selected} target={target} onNavigate={() => navigateToObject(selected)} onClose={() => { setSelected(null); setTarget(null) }} />}
      </div>
    </ReportTableLayout>
  )
}
