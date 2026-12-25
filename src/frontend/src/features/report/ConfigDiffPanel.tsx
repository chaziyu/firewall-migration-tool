import { useDeferredValue, useMemo, useRef, useState } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { FilterToolbar } from '../../components/templates'
import { ToolbarDisclosure } from '../../components/templates/ToolbarDisclosure'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { FileUpload } from '../source/FileUpload'
import { acceptsReadSourceFile, readSourceFileAccept } from '../source/autoDetect'
import { useWorkspaceOptional } from '../../context/useWorkspace'
import { runConfigDiff } from '../source/sourceApi'
import type { ConfigDiffResponse, ConfigDiffRow } from '../source/types'
import { downloadCsvRows } from './presentation/columns'
import { VENDOR_DISPLAY_NAMES } from './types'
import './simulatorsAndDiff.css'

type ChangeRow = ConfigDiffRow & { rowId: string; domain: string }
const CHANGE_TYPES = ['added', 'modified', 'removed', 'moved', 'review'] as const
const label = (type: string) => type.charAt(0).toUpperCase() + type.slice(1)
const sideText = (row: ChangeRow, side: 'before' | 'after') => row.fields?.map(f => f[side] === null ? '—' : f.field + ': ' + f[side]).join(' · ') || '—'

export function ConfigDiffPanel({ vendor, sourceEvidence, currentFilename }: {
  vendor: string
  sourceEvidence: SourceEvidence
  currentFilename: string
}) {
  const workspace = useWorkspaceOptional()
  const choice = vendor === 'fortigate' || vendor === 'cisco_asa' || vendor === 'juniper_srx' || vendor === 'palo_alto' ? vendor : null
  // The comparison endpoint accepts native configs, not collection JSON or archives.
  const acceptExt = choice ? readSourceFileAccept(choice)?.split(',').filter(extension => extension !== '.json').join(',') : undefined
  const vendorLabel = VENDOR_DISPLAY_NAMES[vendor] || vendor || 'Current vendor'
  const [compareFile, setCompareFile] = useState<File | null>(null)
  const [filter, setFilter] = useState('all')
  const [category, setCategory] = useState('')
  const [scope, setScope] = useState('')
  const [query, setQuery] = useState('')
  const deferredQuery = useDeferredValue(query)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ConfigDiffResponse | null>(null)
  const [selected, setSelected] = useState<ChangeRow | null>(null)
  const [editing, setEditing] = useState(false)
  const requestId = useRef(0)

  async function compare(file: File | null) {
    const id = ++requestId.current
    setCompareFile(file)
    setResult(null)
    setSelected(null)
    setError(null)
    setFilter('all')
    setCategory('')
    setScope('')
    setQuery('')
    setEditing(false)
    if (!file) { setLoading(false); return }
    setLoading(true)
    try {
      const res = await runConfigDiff(vendor, sourceEvidence, file)
      if (id === requestId.current) setResult(res)
    } catch (err: unknown) {
      if (id === requestId.current) setError(err instanceof Error ? err.message : 'Configuration comparison failed')
    } finally {
      if (id === requestId.current) setLoading(false)
    }
  }

  const rows = useMemo<ChangeRow[]>(() => (result?.domains ?? []).flatMap((domain, index) =>
    domain.rows.map((row, rowIndex) => ({ ...row, domain: domain.name, rowId: row.id ?? index + ':' + rowIndex }))), [result])
  const scopes = useMemo(() => [...new Set(rows.map(row => row.scope).filter((value): value is string => Boolean(value)))].sort(), [rows])
  const filtered = useMemo(() => {
    const needle = deferredQuery.trim().toLowerCase()
    return rows.filter(row => (filter === 'all' || row.change_type === filter) &&
      (!category || row.domain === category) && (!scope || row.scope === scope) &&
      (!needle || [row.item, row.domain, row.scope, row.object_type, row.details, ...(row.fields ?? []).flatMap(f => [f.field, f.before, f.after])]
        .some(value => String(value ?? '').toLowerCase().includes(needle))))
  }, [rows, filter, category, scope, deferredQuery])
  const columns = useMemo<DataTableColumn<ChangeRow>[]>(() => [
    { key: 'change', label: 'Change', widthPx: 90, cellText: row => row.change,
      renderCell: row => <span className={'fw-compare-' + row.change_type}>{row.change}</span> },
    { key: 'domain', label: 'Category', widthPx: 150, cellText: row => row.domain },
    { key: 'item', label: 'Item', widthPx: 200, mono: true, cellText: row => row.item,
      renderCell: row => <button type="button" className="fw-compare-item" title={row.item} onClick={() => setSelected(row)}>{row.item}</button> },
    { key: 'fields', label: 'Changed fields / Details', widthPx: 210, cellText: row => row.fields?.length ? row.fields.map(f => f.field).join(', ') : row.details },
    { key: 'before', label: 'Before', widthPx: 180, cellText: row => sideText(row, 'before') },
    { key: 'after', label: 'After', widthPx: 180, cellText: row => sideText(row, 'after') },
  ], [])

  function exportRows() {
    const records = filtered.flatMap(row => row.fields?.length ? row.fields.map(f => ({
      change: row.change, category: row.domain, scope: row.scope ?? '', item: row.item,
      field: f.field, before: f.before ?? '', after: f.after ?? '', details: row.details,
    })) : [{ change: row.change, category: row.domain, scope: row.scope ?? '', item: row.item,
      field: '', before: '', after: '', details: row.details }])
    downloadCsvRows(['change', 'category', 'scope', 'item', 'field', 'before', 'after', 'details'], records, 'config_comparison.csv')
  }

  return (
    <section className={'fw-compare-panel' + (result && !editing ? ' fw-compare-complete' : '')} aria-label="Compare Config">
      {!result || editing ? <>
        <div className="fw-compare-baseline-row" aria-label="Baseline configuration">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9zm0 0v6h6M8 15l2 2 4-4"/></svg>
          <div className="fw-compare-baseline-text">
            <span className="fw-compare-note">Baseline configuration</span>
            <strong className="fw-compare-filename" title={currentFilename}>{currentFilename}</strong>
          </div>
          <span className="fw-compare-note">{vendorLabel}</span>
          {editing && <Button type="button" variant="secondary" size="compact" onClick={() => setEditing(false)}>Return to results</Button>}
        </div>
        <div className="fw-compare-upload" aria-label="Comparison configuration">
          <FileUpload file={editing ? null : compareFile} disabled={loading || !choice} accept={acceptExt}
            browserPicker
            maxBytes={(workspace?.maxUploadMb ?? 500) * 1024 ** 2}
            validateFile={file => choice && acceptsReadSourceFile(choice, file.name) && !file.name.toLowerCase().endsWith('.json') ? null
              : 'Choose a supported native ' + vendorLabel + ' configuration file.'}
            title="Drop comparison configuration here"
            helpText={(acceptExt?.split(',').join(', ') ?? 'Native configuration') + ' · Automatically compares on selection'}
            onChange={file => void compare(file)} />
        </div>
        <p className="fw-compare-note">Compare snapshots from the same vendor. Changes are relative to the loaded baseline; coverage is limited to supported configuration evidence, not runtime state.</p>
        {loading && <LoadingState label="Comparing configurations…" />}
        {error && <><ErrorBanner message={error} />{compareFile && <Button type="button" variant="secondary" size="compact" onClick={() => void compare(compareFile)}>Retry comparison</Button>}</>}
      </> : <>
        <div className="fw-compare-toolbar">
          <div className="fw-compare-files">
            <span className="fw-compare-note">Baseline</span><strong className="fw-compare-filename" title={result.before_name}>{result.before_name}</strong>
            <span aria-hidden="true">→</span>
            <span className="fw-compare-note">Comparison</span><strong className="fw-compare-filename" title={result.after_name}>{result.after_name}</strong>
          </div>
          <Button type="button" variant="secondary" size="compact" onClick={() => setEditing(true)}>Replace file</Button>
        </div>
        <div className="fw-compare-toolbar">
          <div className="fw-compare-counts" aria-label="Change totals">
            {CHANGE_TYPES.filter(type => type === 'added' || type === 'modified' || type === 'removed' || (result.summary[type] ?? 0) > 0).map(type =>
              <span key={type} className={'fw-compare-' + type}>{(result.summary[type] ?? 0).toLocaleString()} {label(type)}</span>)}
          </div>
          <ToolbarDisclosure label={result.truncated ? 'Coverage · Results truncated' : 'Comparison coverage'}>
            <p className="fw-compare-note">Added and removed records are relative to the baseline configuration.</p>
            <p className="fw-compare-note">{result.warning || 'Only supported typed fields were compared. No changes does not prove full configuration equivalence.'}</p>
            {!!result.coverage?.length && <p className="fw-compare-note">Compared categories: {result.coverage.join(', ')}</p>}
            {result.truncated && <p className="fw-compare-note">CSV exports the available filtered rows only.</p>}
          </ToolbarDisclosure>
        </div>
        {result.truncated && <p className="fw-compare-note" role="status">Partial result: {rows.length.toLocaleString()} of {result.summary.total.toLocaleString()} changes available.</p>}
        {!result.has_diff ? <p className="fw-compare-note" role="status">No differences detected in the compared evidence. This is not proof of complete configuration equivalence.</p> : <>
          <FilterToolbar query={query} onQueryChange={value => { setQuery(value); setSelected(null) }} placeholder="Search changes…" filters={<>
            <select aria-label="Category" value={category} onChange={e => { setCategory(e.target.value); setSelected(null) }}>
              <option value="">All categories</option>{result.domains.map(domain => <option key={domain.name}>{domain.name}</option>)}
            </select>
            <select aria-label="Change type" value={filter} onChange={e => { setFilter(e.target.value); setSelected(null) }}>
              <option value="all">All changes</option>{CHANGE_TYPES.map(type => <option key={type} value={type}>{label(type)}</option>)}
            </select>
            {scopes.length > 0 && <select aria-label="Scope" value={scope} onChange={e => { setScope(e.target.value); setSelected(null) }}>
              <option value="">All scopes</option>{scopes.map(value => <option key={value}>{value}</option>)}
            </select>}
          </>} actions={<Button type="button" variant="secondary" size="compact" disabled={!filtered.length} onClick={exportRows}>Export CSV</Button>} />
          <div className="fw-compare-table">
            <DataTable layout="fill" rows={filtered} columns={columns} rowKey={row => row.rowId} resizable
              resetKey={[filter, category, scope, deferredQuery].join(':')} ariaLabel="Configuration changes"
              wrapClassName="report-table-wrap fw-compare-table-scroll" tableClassName="report-table fw-table"
              emptyMessage="No matching changes." />
          </div>
          {selected && <section className="fw-compare-details" aria-label="Selected change">
            <div className="fw-compare-toolbar"><strong>{selected.item}</strong><Button type="button" variant="text" size="compact" onClick={() => setSelected(null)}>Close details</Button></div>
            <p className="fw-compare-note">{selected.domain} · {selected.scope || 'Scope not supplied'} · {selected.change}</p>
            {selected.fields?.length ? <dl><div><dt>Field</dt><dd>Before</dd><dd>After</dd></div>{selected.fields.map(f => <div key={f.field}><dt>{f.field}</dt><dd>{f.before ?? '—'}</dd><dd>{f.after ?? '—'}</dd></div>)}</dl> : <p>{selected.details}</p>}
            {selected.ambiguous_identity && <p className="fw-compare-note">Duplicate identity: verify occurrence matching manually.</p>}
          </section>}
          <footer className="fw-compare-note" role="status">{filtered.length.toLocaleString()} shown of {rows.length.toLocaleString()} available · {result.summary.total.toLocaleString()} total change records</footer>
        </>}
      </>}
    </section>
  )
}
