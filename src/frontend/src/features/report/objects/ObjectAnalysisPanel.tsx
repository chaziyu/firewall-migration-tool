import { useEffect, useRef, useState, type ReactNode } from 'react'
import { TabBar } from '../../../components/templates/TabBar'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { ToolbarDisclosure } from '../../../components/templates/ToolbarDisclosure'
import { saveBlobWithFallback } from '../../../platform/desktop/files'
import { discardTransfer } from '../../../platform/desktop/transfers'
import { exportObjectAnalysis } from '../../source/sourceApi'
import { labels, modes, type Context, type Mode, type Query, type Response } from './analysis/types'

type Coverage = Response<Mode>['coverage']
import { useObjectAnalysis } from './analysis/useObjectAnalysis'
import { DuplicateAnalysisTable, OverlapAnalysisTable, Pager, UncertainEvidence, UsageAnalysisTable } from './analysis/Results'
import styles from './analysis/ObjectAnalysis.module.css'

const filters = {
  duplicates: ['duplicate_name', 'same_static_definition', 'equivalent_address_set'],
  overlaps: ['review', 'equal', 'partial_overlap', 'contains'],
  usage: ['referenced', 'no_references_found', 'unverified'],
}
const summaries = {
  duplicates: { duplicate_names: 'Duplicate names', equivalent_groups: 'Equivalent groups', affected_objects: 'Affected objects' },
  overlaps: { equal: 'Equal ranges', partial_overlap: 'Partial overlaps', contains: 'Containment' },
  usage: { referenced: 'Referenced', no_references_found: 'No references found', unverified: 'Unverified' },
}
const notes = {
  duplicates: 'Review references, interfaces and metadata before consolidating equivalent definitions.',
  overlaps: 'Review candidates include equal and partial overlaps. Choose Containment to explore nested networks.',
  usage: 'Counts show unique owners. Select a count to inspect reference occurrences.',
}

function ExportButtons({ context, mode, query }: { context: Context; mode: Mode; query: Query }) {
  const controller = useRef<AbortController | null>(null)
  const [status, setStatus] = useState('')
  useEffect(() => () => controller.current?.abort(), [])
  async function download(format: 'csv' | 'xlsx') {
    controller.current = new AbortController()
    const { signal } = controller.current
    setStatus('Exporting…')
    try {
      const file = await exportObjectAnalysis(context.vendor, context.sourceEvidence, mode, query, format, signal)
      if (signal.aborted) {
        if ('token' in file) await discardTransfer(file.token)
        return
      }
      const saved = await saveBlobWithFallback(file, 'address-' + mode + '.' + format)
      if (!signal.aborted) setStatus(saved.status === 'cancelled' ? 'Cancelled' : 'Export ready')
    } catch (cause) {
      if (!signal.aborted) setStatus(cause instanceof Error ? cause.message : 'Export failed')
    }
  }
  return <div className={styles.controls}>
    {(['csv', 'xlsx'] as const).map(format => <button key={format} type="button" className="secondary-button"
      disabled={status === 'Exporting…'} onClick={() => void download(format)}>Export {format === 'csv' ? 'CSV' : 'Excel'}</button>)}
    <span role="status">{status}</span>
  </div>
}

function AnalysisSummary({ mode, summary }: { mode: Mode; summary: Record<string, number> }) {
  return <div className={styles.summary}>{Object.entries(summaries[mode]).map(([key, label]) =>
    <div key={key} title={notes[mode]}>{label}<strong>{(summary[key] ?? 0).toLocaleString()}</strong></div>)}</div>
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className={styles.field}><span>{label}</span>{children}</label>
}

function AnalysisFilters({ mode, query, change, scopes }: {
  mode: Mode; query: Query; change: (patch: Query) => void; scopes: string[]
}) {
  const count = Number(Boolean(query.scope)) + Number(Boolean(query.family)) + Number(Boolean(query.filter && query.filter !== (mode === 'overlaps' ? 'review' : ''))) + Number(Boolean(query.sort && query.sort !== 'name'))
  return <FilterToolbar query={query.search ?? ''} onQueryChange={search => change({ search })}
    placeholder="Name or address" filters={<ToolbarDisclosure label={count ? `Filters (${count})` : 'Filters'}>
    <Field label="Finding type">
      <select name="filter" value={query.filter ?? ''} onChange={e => change({ filter: e.target.value })}>
        {mode !== 'overlaps' && <option value="">All findings</option>}
        {filters[mode].map(key => <option key={key} value={key}>{labels[key]}</option>)}
      </select>
    </Field>
    <Field label="Scope">
      <select name="scope" value={query.scope ?? ''} onChange={e => change({ scope: e.target.value })}>
        <option value="">All scopes</option>{scopes.map(scope => <option key={scope}>{scope}</option>)}
      </select>
    </Field>
    {mode === 'overlaps' && <Field label="Address family">
      <select name="family" value={query.family ?? ''} onChange={e => change({ family: e.target.value })}>
        <option value="">All families</option><option value="4">IPv4</option><option value="6">IPv6</option>
      </select>
    </Field>}
    <Field label="Sort by">
    <select name="sort" value={query.sort ?? 'name'} onChange={e => change({ sort: e.target.value })}>
      <option value="name">{mode === 'overlaps' ? 'Network ascending' : 'Name A–Z'}</option>
      <option value="-name">{mode === 'overlaps' ? 'Network descending' : 'Name Z–A'}</option>
      {mode !== 'overlaps' && <option value="-count">{mode === 'usage' ? 'Most direct references' : 'Largest groups'}</option>}
    </select>
    </Field>
    <button type="button" className="filter-clear" onClick={() => change({ search: '', scope: '', family: '', filter: mode === 'overlaps' ? 'review' : '', sort: 'name' })}>Clear filters</button>
    </ToolbarDisclosure>} />
}

function Coverage({ coverage }: { coverage: Coverage }) {
  const warn = !coverage.complete || coverage.uncertain > 0
  return <details className={styles.coverage} data-warn={warn || undefined}>
    <summary>{warn ? 'Coverage is incomplete: review before acting' : 'Coverage details'}</summary>
    <ul>
      <li>{coverage.analyzed.toLocaleString()} addresses analyzed</li>
      <li>{coverage.excluded.toLocaleString()} excluded from static checks</li>
      <li>{coverage.uncertain.toLocaleString()} unresolved or uncertain references</li>
      <li>{coverage.cycles.toLocaleString()} reference cycles</li>
    </ul>
    <p>{coverage.limitation}</p>
  </details>
}

export function ObjectAnalysisPanel({ active, onBack, ...context }: Context & { active: boolean; onBack?: () => void }) {
  const [mode, setMode] = useState<Mode>('duplicates')
  const [queries, setQueries] = useState<Record<Mode, Query>>({ duplicates: {}, overlaps: { filter: 'review' }, usage: {} })
  const query = queries[mode]
  function change(patch: Query) {
    setQueries(prev => ({ ...prev, [mode]: { ...prev[mode], offset: 0, ...patch } }))
  }
  const { data, error, retry } = useObjectAnalysis(context, mode, query, active)
  if (!active) return null
  const coverage = data?.coverage
  return <section aria-labelledby="object-analysis-title" className={styles.workspace}>
    <div className="ui-section-header">
      <div className="ui-section-heading-group">
        <h2 id="object-analysis-title" className="ui-section-title">Object Analysis</h2>
        <p className="ui-section-desc">Address duplicates, overlaps and reference usage across the configuration.</p>
      </div>
      <button type="button" className="secondary-button button-compact" onClick={onBack}>Back to Objects</button>
    </div>
    <TabBar
      compact
      ariaLabel="Address analysis"
      activeId={mode}
      onChange={(id) => setMode(id as Mode)}
      tabs={(Object.keys(modes) as Mode[]).map(key => ({
        id: key,
        domId: 'analysis-' + key,
        ariaControls: 'results-' + key,
        label: modes[key],
      }))}
    />
    <section role="tabpanel" aria-labelledby={'analysis-' + mode} id={'results-' + mode} className={styles.workspace}>
      <p className={styles.note}>{notes[mode]}</p>
      {data && <AnalysisSummary mode={mode} summary={data.summary} />}
      <AnalysisFilters mode={mode} query={query} change={change} scopes={data?.scopes ?? (query.scope ? [query.scope] : [])} />
      {error ? <div role="alert">{error} <button type="button" onClick={retry}>Retry</button></div>
        : !data || !coverage ? <span role="status">Analyzing addresses…</span>
        : <>
          <Coverage coverage={coverage} />
          {mode === 'usage' && coverage.uncertain > 0 && <UncertainEvidence context={context} />}
          {!data.results.length ? <p role="status">No matching findings.{!coverage.complete && ' Reference evidence is incomplete.'}</p>
            : data.analysis_type === 'duplicates' ? <DuplicateAnalysisTable context={context} rows={data.results} />
            : data.analysis_type === 'usage' ? <UsageAnalysisTable context={context} rows={data.results} />
            : <OverlapAnalysisTable context={context} rows={data.results} query={query} />}
          <div role="toolbar" aria-label="Results navigation and export" className={styles.footer}>
            <span>{data.pagination.total?.toLocaleString()} results</span>
            <Field label="Rows per page">
              <select name="limit" value={query.limit ?? 50} onChange={e => change({ limit: Number(e.target.value) })}>
                {[25, 50, 100].map(n => <option key={n} value={n}>{n}</option>)}
              </select>
            </Field>
            <Pager {...data.pagination} more={data.pagination.has_more} change={offset => change({ offset })} />
            <ExportButtons context={context} mode={mode} query={query} />
          </div>
        </>}
    </section>
  </section>
}
