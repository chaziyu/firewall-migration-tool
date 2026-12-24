import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { ErrorBanner } from '../../../components/common/ErrorBanner'
import { LoadingState } from '../../../components/common/LoadingState'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import type { LifecycleCardData, SourcePreviewData } from '../../source/types'
import { fetchReferenceCves, type CveRecord, type CveReferenceResponse } from './cveApi'
import {
  cvssToneClass,
  detectedFirmwareVersion,
  filterAndSortCves,
  formatCveDate,
  getVendorCveMapping,
  isSafeHttpsUrl,
  type CveSeverityFilter,
  type CveSortColumn,
} from './cveFilters'
import './RelatedCvesPanel.css'

const MONITOR_HOME_URL = 'https://security-cve-monitor.23120943.workers.dev/'

interface RelatedCvesPanelProps {
  data: SourcePreviewData
  activeLifecycle?: LifecycleCardData | null
}

export function RelatedCvesPanel({ data, activeLifecycle = null }: RelatedCvesPanelProps) {
  const mapping = useMemo(() => getVendorCveMapping(data.vendor), [data.vendor])
  const firmware = useMemo(() => detectedFirmwareVersion(data, activeLifecycle), [data, activeLifecycle])

  const [dataset, setDataset] = useState<CveReferenceResponse | null>(null)
  const [loading, setLoading] = useState(() => Boolean(mapping))
  const [error, setError] = useState<string | null>(null)
  const [productMode, setProductMode] = useState<'preferred' | 'all'>(() =>
    mapping && mapping.keywords.length > 0 ? 'preferred' : 'all',
  )
  const [severity, setSeverity] = useState<CveSeverityFilter>('all')
  const [query, setQuery] = useState('')
  const [sortCol, setSortCol] = useState<CveSortColumn>('date')
  const [sortAsc, setSortAsc] = useState(false)
  const abortRef = useRef<AbortController | null>(null)

  const runFetch = useCallback(async (refresh: boolean, controller: AbortController) => {
    try {
      const payload = await fetchReferenceCves({ refresh, signal: controller.signal })
      if (controller.signal.aborted) return
      setDataset(payload)
      setError(payload.status === 'unavailable' && payload.error ? payload.error : null)
    } catch (err) {
      if (controller.signal.aborted) return
      setError(err instanceof Error ? err.message : 'Unable to load CVE advisory data.')
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }, [])

  const load = useCallback((refresh = false) => {
    if (!mapping) return
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setLoading(true)
    setError(null)
    void runFetch(refresh, controller)
  }, [mapping, runFetch])

  useEffect(() => {
    if (!mapping) return
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    fetchReferenceCves({ refresh: false, signal: controller.signal })
      .then((payload) => {
        if (controller.signal.aborted) return
        setDataset(payload)
        setError(payload.status === 'unavailable' && payload.error ? payload.error : null)
      })
      .catch((err) => {
        if (controller.signal.aborted) return
        setError(err instanceof Error ? err.message : 'Unable to load CVE advisory data.')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => {
      controller.abort()
    }
  }, [mapping])

  const rows = useMemo(() => {
    if (!mapping || !dataset?.records.length) return []
    return filterAndSortCves(dataset.records, mapping, {
      productMode,
      severity,
      query,
      sortCol,
      sortAsc,
    })
  }, [dataset, mapping, productMode, query, severity, sortAsc, sortCol])

  const handleSort = (col: string) => {
    const next = col as CveSortColumn
    if (sortCol === next) {
      setSortAsc((prev) => !prev)
    } else {
      setSortCol(next)
      setSortAsc(next === 'id' || next === 'title')
    }
  }

  const columns: DataTableColumn<CveRecord>[] = useMemo(() => [
    {
      key: 'id',
      label: 'CVE ID',
      widthPx: 145,
      mono: true,
      sortable: true,
      cellText: (row) => row.id,
      renderCell: (row) => {
        const href = isSafeHttpsUrl(row.advisoryUrl) ? row.advisoryUrl : null
        return href ? (
          <a
            className="fw-cve-link"
            href={href}
            target="_blank"
            rel="noopener noreferrer"
            onClick={(event) => event.stopPropagation()}
          >
            {row.id}
          </a>
        ) : (
          <span>{row.id}</span>
        )
      },
    },
    {
      key: 'title',
      label: 'Title',
      widthPx: 420,
      widthKind: 'content',
      sortable: true,
      cellText: (row) => row.title,
    },
    {
      key: 'cvss',
      label: 'CVSS',
      widthPx: 88,
      sortable: true,
      cellText: (row) => (typeof row.cvss === 'number' ? row.cvss.toFixed(1) : '—'),
      renderCell: (row, _index, text) => (
        <span className={cvssToneClass(row.cvss) || undefined}>{text}</span>
      ),
    },
    {
      key: 'date',
      label: 'Date',
      widthPx: 96,
      sortable: true,
      cellText: (row) => formatCveDate(row),
    },
  ], [])

  if (!mapping) {
    return (
      <section className="fw-cve-panel" aria-label="Related CVEs">
        <div className="fw-cve-header">
          <div>
            <h3 className="fw-cve-title">Related CVEs</h3>
            <p className="fw-cve-subtitle">
              CVE Monitor coverage is not available for this vendor ({String(data.vendor || 'unknown')}).
            </p>
          </div>
          <a className="fw-cve-monitor-link" href={MONITOR_HOME_URL} target="_blank" rel="noopener noreferrer">
            CVE Monitor
          </a>
        </div>
      </section>
    )
  }

  const monitorHref = isSafeHttpsUrl(dataset?.monitorUrl) ? dataset!.monitorUrl : MONITOR_HOME_URL
  const heading = mapping.preferredProduct === mapping.vendorLabel
    ? mapping.vendorLabel
    : `${mapping.vendorLabel} · ${mapping.preferredProduct}`

  return (
    <section className="fw-cve-panel" aria-label="Related CVEs">
      <div className="fw-cve-header">
        <div>
          <h3 className="fw-cve-title">{heading}</h3>
          <p className="fw-cve-subtitle">
            {firmware ? `Detected firmware: ${firmware}` : 'Detected firmware: Not reported'}
          </p>
        </div>
        <a className="fw-cve-monitor-link" href={monitorHref} target="_blank" rel="noopener noreferrer">
          CVE Monitor
        </a>
      </div>

      {dataset?.stale && (
        <p className="fw-cve-stale-note" role="status">
          Showing cached advisory data from the last successful retrieval.{dataset.error ? ` ${dataset.error}` : ''}
        </p>
      )}

      {error && !dataset?.records.length && <ErrorBanner message={error} />}

      <FilterToolbar
        query={query}
        onQueryChange={setQuery}
        placeholder="Filter CVE ID, title, or product"
        resultCount={dataset ? rows.length : undefined}
        filters={
          <>
            {mapping.keywords.length > 0 && (
              <select
                className="fw-cve-filter-select"
                aria-label="Product filter"
                value={productMode}
                onChange={(event) => setProductMode(event.target.value as 'preferred' | 'all')}
              >
                <option value="preferred">{mapping.preferredProduct}</option>
                <option value="all">All vendor products</option>
              </select>
            )}
            <select
              className="fw-cve-filter-select"
              aria-label="Severity filter"
              value={severity}
              onChange={(event) => setSeverity(event.target.value as CveSeverityFilter)}
            >
              <option value="all">All severities</option>
              <option value="critical">Critical (9.0+)</option>
              <option value="high">High (7.0–8.9)</option>
              <option value="medium">Medium (4.0–6.9)</option>
              <option value="low">Low (0.0–3.9)</option>
              <option value="unknown">Unknown score</option>
            </select>
          </>
        }
        actions={
          <button
            type="button"
            className="fw-cve-refresh-btn"
            onClick={() => void load(true)}
            disabled={loading}
            aria-label="Refresh CVE advisories"
            title="Refresh CVE advisories"
          >
            {loading ? 'Refreshing…' : 'Refresh'}
          </button>
        }
      />

      {loading && !dataset ? (
        <LoadingState label="Loading CVE advisories…" />
      ) : (
        <div className="fw-cve-table-wrap">
          <DataTable
            layout="fill"
            resizable
            rows={rows}
            columns={columns}
            rowKey={(row) => `${row.vendorId}:${row.id}`}
            sortCol={sortCol}
            sortAsc={sortAsc}
            onSort={handleSort}
            resetKey={[productMode, severity, query].join(':')}
            wrapClassName="report-table-wrap"
            tableClassName="report-table fw-table"
            emptyMessage={dataset?.status === 'unavailable' || (error && !dataset)
              ? 'CVE advisory data is unavailable.'
              : 'No matching advisories for the current filters.'}
            ariaLabel="Related CVEs"
          />
        </div>
      )}

      <p className="fw-cve-notice">
        Related advisories only; firmware applicability is not assessed. Rolling 120-day coverage.
        {dataset?.coverageStart ? ` Coverage start: ${dataset.coverageStart.slice(0, 10)}.` : ''}
      </p>
    </section>
  )
}
