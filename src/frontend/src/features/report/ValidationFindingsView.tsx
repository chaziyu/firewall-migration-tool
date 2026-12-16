import { useEffect, useMemo, useRef, useState } from 'react'
import { fetchPreviewSection } from '../source/sourceApi'
import type { SourcePreviewData } from '../source/types'
import { fieldLabel, findingGroupKey, findingGroups, matchingSourceRows } from './presentation/columns'
import { asRecord, asRows, compactValue, reportSearchText, safeValue } from './reportFormatting'
import { validationTarget } from './validationTargets'
import { FilterToolbar } from '../../components/templates/FilterToolbar'
import { ToolbarDisclosure } from '../../components/templates/ToolbarDisclosure'
import { ReportDetails } from './ReportDetails'

type Finding = Record<string, unknown>
export type ValidationTarget = { section: string; label: string; rows: unknown[] }

function text(value: unknown): string {
  if (value === null || value === undefined || value === '') return compactValue(value)
  if (Array.isArray(value)) return value.length ? value.map(text).join(', ') : '(empty list)'
  if (typeof value === 'object') return 'Structured details'
  return String(value)
}

const VALIDATION_ROW_HEIGHT = 56
const VIRTUAL_OVERSCAN = 8
const VIRTUAL_THRESHOLD = 50
// Bounds initial mount before clientHeight is measured so large tables never render thousands of DOM rows.
const DEFAULT_VIRTUAL_VIEWPORT_HEIGHT = 600

function useVirtualRows<T>(rows: T[], rowHeight: number, resetKey: unknown) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const rafRef = useRef<number | null>(null)
  const [scrollState, setScrollState] = useState({ scrollTop: 0, viewportHeight: 0 })

  useEffect(() => {
    const element = wrapRef.current
    if (!element) return
    if (element.scrollTop) element.scrollTop = 0
    const nextHeight = element.clientHeight ?? 0
    setScrollState((current) => (current.scrollTop === 0 && current.viewportHeight === nextHeight ? current : { scrollTop: 0, viewportHeight: nextHeight }))
  }, [rows, resetKey])

  useEffect(() => () => {
    if (rafRef.current !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafRef.current)
    }
  }, [])

  function onScroll(event: React.UIEvent<HTMLDivElement>) {
    const target = event.currentTarget
    const nextTop = target.scrollTop
    const nextHeight = target.clientHeight
    const apply = () => {
      rafRef.current = null
      setScrollState((current) => (current.scrollTop === nextTop && current.viewportHeight === nextHeight ? current : { scrollTop: nextTop, viewportHeight: nextHeight }))
    }
    if (typeof requestAnimationFrame === 'function') {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current)
      rafRef.current = requestAnimationFrame(apply)
    } else {
      apply()
    }
  }

  const virtualize = rows.length > VIRTUAL_THRESHOLD
  const effectiveHeight = (scrollState?.viewportHeight ?? 0) > 0 ? scrollState.viewportHeight : DEFAULT_VIRTUAL_VIEWPORT_HEIGHT
  const scrollTop = scrollState?.scrollTop ?? 0
  const startIndex = virtualize ? Math.max(0, Math.floor(scrollTop / rowHeight) - VIRTUAL_OVERSCAN) : 0
  const endIndex = virtualize ? Math.min(rows.length, Math.ceil((scrollTop + effectiveHeight) / rowHeight) + VIRTUAL_OVERSCAN) : rows.length
  return {
    wrapRef,
    onScroll,
    startIndex,
    visibleRows: virtualize ? rows.slice(startIndex, endIndex) : rows,
    topSpacerHeight: startIndex * rowHeight,
    bottomSpacerHeight: (rows.length - endIndex) * rowHeight,
  }
}

export function ValidationSummary({ rows, activeGroup, onGroupChange }: {
  rows: Finding[]
  activeGroup: string
  onGroupChange: (key: string) => void
}) {
  const ordered = findingGroups(rows)
  let errors = 0
  let warnings = 0
  for (const row of rows) {
    const sev = String(row.severity).toLowerCase()
    if (sev === 'error') errors += 1
    else if (sev === 'warning') warnings += 1
  }

  return (
    <section className="validation-summary" aria-label="Validation summary">
      <div className="validation-counts">
        <strong>{rows.length} {rows.length === 1 ? 'finding' : 'findings'}</strong>
        <span>{errors} {errors === 1 ? 'error' : 'errors'}</span>
        <span>{warnings} {warnings === 1 ? 'warning' : 'warnings'}</span>
      </div>
      {!!ordered.length && (
        <div className="validation-groups" aria-label="Finding groups">
          {ordered.map((group) => {
            const key = group.key
            return (
              <button type="button" key={key} className={`validation-group ${activeGroup === key ? 'active' : ''}`} aria-pressed={activeGroup === key} onClick={() => onGroupChange(activeGroup === key ? '' : key)}>
                <span className={`finding-severity severity-${String(group.row.severity ?? 'other').toLowerCase()}`}>{text(group.row.severity || 'Issue')}</span>
                <span className="finding-group-count">{group.count}</span>
                <span>{text(group.row.message || group.row.field || group.row.domain || 'Validation finding')}</span>
              </button>
            )
          })}
        </div>
      )}
    </section>
  )
}

function ValidationFilters({ rows, search, scope, severity, activeGroup, onSearch, onScope, onSeverity, onClear }: {
  rows: Finding[]
  search: string
  scope: string
  severity: string
  activeGroup: string
  onSearch: (value: string) => void
  onScope: (value: string) => void
  onSeverity: (value: string) => void
  onClear: () => void
}) {
  const scopes = useMemo(
    () => [...new Set(rows.map((row) => String(row.scope || row.vdom || '')).filter(Boolean))].sort(),
    [rows],
  )
  const activeFilterCount = Number(Boolean(severity)) + Number(Boolean(scope)) + Number(Boolean(activeGroup))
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
          <button
            type="button"
            className="filter-clear"
            disabled={!search && !scope && !severity && !activeGroup}
            onClick={onClear}
          >
            Clear filters
          </button>
        </ToolbarDisclosure>
      }
    />
  )
}

function renderValidationRows(
  visibleRows: Finding[],
  startIndex: number,
  selected: Finding | null,
  grouped: boolean,
  onSelect: (row: Finding) => void,
  onNavigate: (row: Finding) => void,
) {
  return visibleRows.map((row, offset) => {
    const index = startIndex + offset
    const targetInfo = validationTarget(row)
    return (
      <tr key={`${row.code ?? ''}-${row.domain ?? ''}-${row.object_name ?? ''}-${index}`} className={selected === row ? 'selected' : ''} onClick={() => onSelect(row)}>
        <td><div className="validation-object-cell"><strong>{text(row.object_name)}</strong>{row.object_name != null && targetInfo != null ? <button type="button" className="finding-inline-link" onClick={(event) => { event.stopPropagation(); onNavigate(row) }}>View object →</button> : null}</div></td>
        <td>{text(row.scope ?? row.vdom)}</td><td>{text(row.domain)}<br />{text(row.field)}</td>
        <td><span className={`finding-severity severity-${String(row.severity ?? 'other').toLowerCase()}`}>{text(row.severity ?? 'Issue')}</span></td>
        {!grouped && <td><button type="button" className="finding-message" onClick={(event) => { event.stopPropagation(); onSelect(row) }}>{text(row.message)}</button></td>}
      </tr>
    )
  })
}

function VirtualizedValidationTable({ rows, selected, onSelect, onNavigate, grouped }: {
  rows: Finding[]
  selected: Finding | null
  onSelect: (row: Finding) => void
  onNavigate: (row: Finding) => void
  grouped: boolean
}) {
  const { wrapRef, onScroll, startIndex, visibleRows, topSpacerHeight, bottomSpacerHeight } = useVirtualRows(rows, VALIDATION_ROW_HEIGHT, grouped)
  const colCount = grouped ? 4 : 5
  return (
    <div ref={wrapRef} className="validation-table-wrap" onScroll={onScroll}>
      <table className="validation-table">
        <thead><tr><th>Object</th><th>Scope</th><th>Domain / field</th><th>Severity</th>{!grouped && <th>Finding</th>}</tr></thead>
        <tbody>
          {topSpacerHeight > 0 && <tr aria-hidden="true" className="report-virtual-spacer"><td colSpan={colCount} style={{ height: `${topSpacerHeight}px` }} /></tr>}
          {renderValidationRows(visibleRows, startIndex, selected, grouped, onSelect, onNavigate)}
          {bottomSpacerHeight > 0 && <tr aria-hidden="true" className="report-virtual-spacer"><td colSpan={colCount} style={{ height: `${bottomSpacerHeight}px` }} /></tr>}
        </tbody>
      </table>
    </div>
  )
}

export function ValidationTable({ rows, selected, onSelect, onNavigate, grouped }: {
  rows: Finding[]
  selected: Finding | null
  onSelect: (row: Finding) => void
  onNavigate: (row: Finding) => void
  grouped: boolean
}) {
  if (!rows.length) return <p className="validation-empty">No findings match the current filters.</p>
  if (rows.length > VIRTUAL_THRESHOLD) {
    return <VirtualizedValidationTable rows={rows} selected={selected} onSelect={onSelect} onNavigate={onNavigate} grouped={grouped} />
  }
  return (
    <div className="validation-table-wrap">
      <table className="validation-table">
        <thead><tr><th>Object</th><th>Scope</th><th>Domain / field</th><th>Severity</th>{!grouped && <th>Finding</th>}</tr></thead>
        <tbody>{renderValidationRows(rows, 0, selected, grouped, onSelect, onNavigate)}</tbody>
      </table>
    </div>
  )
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
  const [activeGroup, setActiveGroup] = useState('')
  const [selected, setSelected] = useState<Finding | null>(null)
  const [target, setTarget] = useState<ValidationTarget | null>(null)
  const [requested, setRequested] = useState<Finding | null>(null)
  const [loadError, setLoadError] = useState(false)
  useEffect(() => {
    const vendor = data.vendor
    if (!requested || requested !== selected || !data.source_evidence || !allRows.includes(requested)
      || (vendor !== 'fortigate' && vendor !== 'palo_alto')) return
    const route = validationTarget(requested)
    if (!route) return
    const controller = new AbortController()
    void fetchPreviewSection(vendor, data.source_evidence, route[0], { signal: controller.signal }).then(result => {
      if (controller.signal.aborted) return
      setTarget({ section: route[0], label: route[1], rows: matchingSourceRows(result.rows, requested).map(row => safeValue(row)) })
      setRequested(null)
    }).catch(() => {
      if (!controller.signal.aborted) { setLoadError(true); setRequested(null) }
    })
    return () => controller.abort()
  }, [requested, selected, data.vendor, data.source_evidence, allRows])
  const scopes = useMemo(() => [...new Set(allRows.map((row) => String(row.scope || row.vdom || '')).filter(Boolean))], [allRows])
  const scope = scopes.includes(reportScope) ? reportScope : ''
  const [requestedScope, setRequestedScope] = useState(reportScope)
  if (requestedScope !== reportScope) { setRequestedScope(reportScope); setSelected(null); setTarget(null) }

  const matchingRows = useMemo(() => {
    const query = search.toLowerCase()
    if (!query && !scope && !severity) return allRows
    return allRows.filter((row) => {
      if (scope && (row.scope || row.vdom) !== scope) return false
      if (severity && String(row.severity || '').toLowerCase() !== severity) return false
      if (query) return reportSearchText(row).includes(query)
      return true
    })
  }, [allRows, scope, severity, search])
  const matchingGroups = useMemo(() => findingGroups(matchingRows), [matchingRows])
  const group = matchingGroups.find((item) => item.key === activeGroup)
  const filteredRows = useMemo(() => matchingRows.filter((row) => !activeGroup
    || findingGroupKey(row) === activeGroup), [matchingRows, activeGroup])

  function clearFilters() {
    setSearch('')
    onReportScope('')
    setSeverity('')
    setActiveGroup('')
  }

  function navigateToObject(finding: Finding) {
    const route = validationTarget(finding)
    if (!route || finding.object_name == null) return
    const rows = matchingSourceRows(asRows(sections[route[0]]), finding)
    setSelected(finding)
    setLoadError(false)
    if (!rows.length && data.deferred_sections?.[route[0]] && data.source_evidence &&
        (data.vendor === 'fortigate' || data.vendor === 'palo_alto')) {
      setRequested(finding)
      setTarget(null)
      return
    }
    setRequested(null)
    setTarget({ section: route[0], label: route[1], rows: rows.map((row) => safeValue(row)) })
  }

  return (
    <div className="validation-report">
      <h3>Config warnings</h3>
      <ValidationFilters rows={allRows} search={search} scope={scope} severity={severity} activeGroup={group?.key ?? ''} onSearch={(value) => { setSearch(value); setSelected(null) }} onScope={(value) => { onReportScope(value); setSelected(null) }} onSeverity={(value) => { setSeverity(value); setSelected(null) }} onClear={() => { clearFilters(); setSelected(null) }} />
      <ValidationSummary rows={matchingRows} activeGroup={group?.key ?? ''} onGroupChange={(key) => { setActiveGroup(key); setSelected(null) }} />
      {group && <p className="validation-group-explanation"><strong>{group.count} affected findings</strong> · {text(group.row.message)}</p>}
      <div className={`validation-workspace${selected && filteredRows.includes(selected) ? ' has-details' : ''}`}>
        <ValidationTable rows={filteredRows} selected={selected} grouped={!!group} onSelect={(row) => { setRequested(null); setLoadError(false); setSelected(row); setTarget(null) }} onNavigate={navigateToObject} />
        {active && selected && loadError && <p role="alert">Could not load the source object. Try View object again.</p>}
        {active && selected && requested === selected && <p role="status">Loading source object…</p>}
        {active && selected && filteredRows.includes(selected) && <ReportDetails finding row={selected} target={target} onNavigate={() => navigateToObject(selected)} onClose={() => { setSelected(null); setTarget(null) }} />}
      </div>
      {!allRows.length && <p className="validation-empty">No config warnings were reported.</p>}
      {!!scopes.length && <p className="validation-scope-note">Findings are reported for {scopes.length} {scopes.length === 1 ? 'scope' : 'scopes'}.</p>}
    </div>
  )
}
