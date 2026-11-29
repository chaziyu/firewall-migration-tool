import { useEffect, useMemo, useState } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { PmChecklistResponse, PmChecklistRow } from '../source/types'
import { fetchPmLookup } from '../source/sourceApi'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'

type StatusFilter = 'all' | 'fail' | 'warn' | 'info' | 'pass'
type SortMode = 'triage' | 'report'

const TRIAGE_RANK: Record<string, number> = {
  fail: 0,
  warn: 1,
  info: 2,
  pass: 3,
}

function parseSectionNo(no: string): [number, number] {
  const [maj, min] = String(no ?? '').split('.').map((part) => Number.parseInt(part, 10))
  return [Number.isFinite(maj) ? maj : 999, Number.isFinite(min) ? min : 999]
}

function compareReportNo(a: PmChecklistRow, b: PmChecklistRow): number {
  const [amaj, amin] = parseSectionNo(a.no)
  const [bmaj, bmin] = parseSectionNo(b.no)
  if (amaj !== bmaj) return amaj - bmaj
  if (amin !== bmin) return amin - bmin
  return String(a.no ?? '').localeCompare(String(b.no ?? ''))
}

function pmAccentClass(status: string): string {
  const key = status.trim().toLowerCase()
  if (key === 'fail') return 'fw-pm-row-fail'
  if (key === 'warn') return 'fw-pm-row-warn'
  if (key === 'info') return 'fw-pm-row-info'
  if (key === 'pass') return 'fw-pm-row-pass'
  return ''
}

function pmBadgeVariant(status: string): 'allow' | 'warn' | 'deny' | 'info' | 'muted' {
  const key = status.trim().toLowerCase()
  if (key === 'pass') return 'allow'
  if (key === 'warn') return 'warn'
  if (key === 'fail') return 'deny'
  if (key === 'info') return 'info'
  return 'muted'
}

function formatPmFindingCopy(row: PmChecklistRow): string {
  const base = `[${row.no}] ${row.task} — ${row.status}: ${row.finding}`
  return row.guidance ? `${base} (Recommendation: ${row.guidance})` : base
}

export function PmLookupPanel({
  vendor,
  sourceEvidence,
  initialData = null,
  onLoaded,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
  initialData?: PmChecklistResponse | null
  onLoaded?: (data: PmChecklistResponse) => void
}) {
  const [state, setState] = useState<{
    vendor: string
    sourceEvidence: SourceEvidence
    data: PmChecklistResponse | null
    error: string | null
  } | null>(null)
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [sortMode, setSortMode] = useState<SortMode>('triage')
  const [search, setSearch] = useState('')
  const [copiedNo, setCopiedNo] = useState<string | null>(null)

  const matchingState =
    state && state.vendor === vendor && state.sourceEvidence === sourceEvidence
      ? state
      : null
  const data = initialData ?? matchingState?.data ?? null
  const loading = !initialData && !matchingState
  const error = !initialData ? matchingState?.error ?? null : null

  useEffect(() => {
    if (initialData) return
    let active = true
    fetchPmLookup(vendor, sourceEvidence)
      .then((res) => {
        if (!active) return
        setState({ vendor, sourceEvidence, data: res, error: null })
        onLoaded?.(res)
      })
      .catch((err: unknown) => {
        if (!active) return
        setState({
          vendor,
          sourceEvidence,
          data: null,
          error: err instanceof Error ? err.message : 'PM Lookup failed',
        })
      })
    return () => { active = false }
  }, [vendor, sourceEvidence, initialData, onLoaded])

  const filteredRows = useMemo<PmChecklistRow[]>(() => {
    const rows = data?.rows ?? []
    const q = search.trim().toLowerCase()
    const filtered = rows.filter((row) => {
      if (statusFilter !== 'all' && row.status.trim().toLowerCase() !== statusFilter) {
        return false
      }
      if (!q) return true
      return [row.no, row.category, row.task, row.status, row.finding, row.guidance]
        .some((val) => String(val ?? '').toLowerCase().includes(q))
    })

    return filtered.slice().sort((a, b) => {
      if (sortMode === 'triage') {
        const ra = TRIAGE_RANK[a.status.trim().toLowerCase()] ?? 9
        const rb = TRIAGE_RANK[b.status.trim().toLowerCase()] ?? 9
        if (ra !== rb) return ra - rb
      }
      return compareReportNo(a, b)
    })
  }, [data?.rows, statusFilter, sortMode, search])

  const categoryGroups = useMemo(() => {
    const groups = new Map<string, { title: string; major: number; rows: PmChecklistRow[] }>()
    for (const row of filteredRows.slice().sort(compareReportNo)) {
      const [major] = parseSectionNo(row.no)
      const label = row.category || 'General'
      const key = `${major}:${label}`
      const existing = groups.get(key)
      if (existing) {
        existing.rows.push(row)
      } else {
        groups.set(key, {
          title: Number.isFinite(major) && major < 999 ? `${major}.0 ${label}` : label,
          major,
          rows: [row],
        })
      }
    }
    return [...groups.values()].sort((a, b) => a.major - b.major)
  }, [filteredRows])

  async function handleCopyFinding(row: PmChecklistRow) {
    if (typeof navigator === 'undefined' || !navigator.clipboard) return
    try {
      await navigator.clipboard.writeText(formatPmFindingCopy(row))
      setCopiedNo(row.no)
      window.setTimeout(() => {
        setCopiedNo((current) => (current === row.no ? null : current))
      }, 1800)
    } catch {
      /* Clipboard write is best-effort. */
    }
  }

  function renderChecklistTable(rows: PmChecklistRow[], showCategory: boolean) {
    return (
      <div className="report-table-wrap" role="region" aria-label="Preventive Maintenance checklist">
        <table className="report-table fw-table fw-pm-table fw-pm-checklist-table">
          <colgroup>
            <col style={{ width: '58px' }} />
            {showCategory && <col style={{ width: '132px' }} />}
            <col style={{ width: '185px' }} />
            <col style={{ width: '82px' }} />
            <col style={{ width: '32%' }} />
            <col style={{ width: '30%' }} />
            <col style={{ width: '104px' }} />
          </colgroup>
          <thead>
            <tr>
              <th scope="col">No.</th>
              {showCategory && <th scope="col">Category</th>}
              <th scope="col">Task</th>
              <th scope="col">Status</th>
              <th scope="col">Config Finding</th>
              <th scope="col">Recommendation / Follow-up</th>
              <th scope="col"><span className="visually-hidden">Copy action</span></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const isCopied = copiedNo === row.no
              return (
                <tr key={row.no} className={pmAccentClass(row.status)}>
                  <td className="fw-cell-mono">{row.no}</td>
                  {showCategory && <td>{row.category}</td>}
                  <td><strong>{row.task}</strong></td>
                  <td>
                    <span className={`fw-badge fw-badge-${pmBadgeVariant(row.status)}`}>
                      {row.status}
                    </span>
                  </td>
                  <td>{row.finding}</td>
                  <td>{row.guidance}</td>
                  <td>
                    <button
                      type="button"
                      className={`fw-pm-copy-btn${isCopied ? ' copied' : ''}`}
                      onClick={() => void handleCopyFinding(row)}
                    >
                      {isCopied ? 'Copied' : 'Copy Finding'}
                    </button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    )
  }

  if (loading) {
    return (
      <div className="fw-pm-panel">
        <LoadingState label="Evaluating Preventive Maintenance checks…" />
      </div>
    )
  }

  if (error && !data) {
    return (
      <div className="fw-pm-panel">
        <ErrorBanner message={error} />
      </div>
    )
  }

  if (!data) return null

  const { summary } = data
  const filters: Array<{ id: StatusFilter; label: string; count: number }> = [
    { id: 'all', label: 'All', count: summary.total },
    { id: 'fail', label: 'Fail', count: summary.fail },
    { id: 'warn', label: 'Warn', count: summary.warn },
    { id: 'info', label: 'Info', count: summary.info },
    { id: 'pass', label: 'Pass', count: summary.pass },
  ]

  return (
    <div className="fw-pm-panel">
      <p className="fw-pm-note">
        Evaluated {summary.total} backup-config verifiable Preventive Maintenance checks (live-only metrics such as CPU, memory, uptime, PSU, and license expiry are omitted).
      </p>

      <div className="report-toolbar fw-table-toolbar">
        <div className="fw-pm-filter-group" role="group" aria-label="Filter PM checks by status">
          {filters.map((item) => (
            <button
              key={item.id}
              type="button"
              aria-pressed={statusFilter === item.id}
              className={`fw-pm-filter-btn${statusFilter === item.id ? ' active' : ''}`}
              onClick={() => setStatusFilter(item.id)}
            >
              {item.label} ({item.count})
            </button>
          ))}
        </div>

        <div className="fw-pm-sort-group" role="group" aria-label="Sort PM checks">
          <button
            type="button"
            aria-pressed={sortMode === 'triage'}
            className={`fw-pm-sort-btn${sortMode === 'triage' ? ' active' : ''}`}
            onClick={() => setSortMode('triage')}
          >
            Triage Order
          </button>
          <button
            type="button"
            aria-pressed={sortMode === 'report'}
            className={`fw-pm-sort-btn${sortMode === 'report' ? ' active' : ''}`}
            onClick={() => setSortMode('report')}
          >
            Report Order
          </button>
        </div>

        <label className="report-search-control">
          <span className="visually-hidden">Filter PM checks</span>
          <input
            type="search"
            value={search}
            placeholder="Filter checks or findings…"
            onChange={(event) => setSearch(event.target.value)}
          />
        </label>
      </div>

      {!filteredRows.length ? (
        <p className="report-empty">No PM checks match the current filter.</p>
      ) : sortMode === 'triage' ? (
        renderChecklistTable(filteredRows, true)
      ) : (
        <div className="fw-pm-groups">
          {categoryGroups.map((group) => {
            const failCount = group.rows.filter((r) => r.status.trim().toLowerCase() === 'fail').length
            const warnCount = group.rows.filter((r) => r.status.trim().toLowerCase() === 'warn').length
            return (
              <details key={group.title} className="fw-pm-group" open>
                <summary className="fw-pm-group-summary">
                  <span className="fw-pm-group-title">
                    <span className="fw-pm-group-chevron" aria-hidden="true">▸</span>
                    {group.title}
                  </span>
                  <span className="fw-pm-group-meta">
                    {failCount > 0 && <span className="fw-badge fw-badge-deny">{failCount} Fail</span>}
                    {warnCount > 0 && <span className="fw-badge fw-badge-warn">{warnCount} Warn</span>}
                    <span className="fw-badge fw-badge-muted">{group.rows.length} checks</span>
                  </span>
                </summary>
                {renderChecklistTable(group.rows, false)}
              </details>
            )
          })}
        </div>
      )}
    </div>
  )
}
