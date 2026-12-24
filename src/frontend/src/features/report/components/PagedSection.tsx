import { useDeferredValue, useEffect, useMemo, useState } from 'react'
import { Button } from '../../../components/common/Button'
import { ErrorBanner } from '../../../components/common/ErrorBanner'
import { LoadingState } from '../../../components/common/LoadingState'
import { fetchPreviewSectionPage, type ReportPage } from '../../source/sourceApi'
import type { SourcePreviewData } from '../../source/types'
import { defaultColumns, rowColumns } from '../presentation/columns'
import { normalizeSectionRows } from '../presentation/sectionGrouping'
import { SourceRowsTable } from '../SourceRowsTable'
import { ReportDetails } from '../ReportDetails'
import type { Finding } from '../types'

export function PagedSection({ data, section, onOpenFull, onNavigateObject, onOpenObjectAnalysis }: {
  data: SourcePreviewData
  section: string
  onOpenFull?: () => void
  onNavigateObject: (id: string, section: string) => void
  onOpenObjectAnalysis?: () => void
}) {
  const [search, setSearch] = useState('')
  const query = useDeferredValue(search)
  const [history, setHistory] = useState([0])
  const offset = history[history.length - 1]
  const [revision, retry] = useState(0)
  const [state, setState] = useState<{ key: string; page?: ReportPage; error?: string } | null>(null)
  const [selected, setSelected] = useState<Finding | null>(null)
  const key = JSON.stringify([query, offset, revision])
  const current = state?.key === key && search === query ? state : null
  const page = current?.page
  useEffect(() => {
    if (!data.vendor || !data.source_evidence || search !== query) return
    const controller = new AbortController()
    void fetchPreviewSectionPage(data.vendor, data.source_evidence, section,
      { offset, limit: 250, search: query }, { signal: controller.signal, evidenceId: data.evidence_id })
      .then(result => {
        if (!controller.signal.aborted) setState({ key, page: result })
      }, error => {
        if (!controller.signal.aborted) setState({ key, error: error instanceof Error ? error.message : 'Could not load report page' })
      })
    return () => controller.abort()
  }, [data.vendor, data.source_evidence, data.evidence_id, section, offset, query, search, key])
  const rows = useMemo(() => normalizeSectionRows(section, page?.rows), [section, page])
  const columns = useMemo(() => defaultColumns(rows, section, data.vendor, rowColumns(rows, section, data.vendor)), [rows, section, data.vendor])
  const changePage = (next: number[]) => {
    setSelected(null)
    setState(null)
    setHistory(next)
  }

  return <>
    <div className="report-toolbar">
      <input type="search" aria-label="Search all report records" placeholder="Search all records"
        value={search} maxLength={256} onChange={event => { setSearch(event.target.value); changePage([0]) }} />
      {onOpenObjectAnalysis && <Button type="button" variant="secondary" size="compact" onClick={onOpenObjectAnalysis}>Object Analysis</Button>}
      <Button type="button" variant="secondary" size="compact" onClick={onOpenFull}>Full table / advanced filters</Button>
    </div>
    <div className="report-toolbar" aria-label="Report pagination">
      <Button type="button" variant="secondary" size="compact" disabled={history.length < 2 || !page}
        onClick={() => changePage(history.slice(0, -1))}>Previous</Button>
      <span role="status">{page ? (page.rows.length ? (page.offset + 1).toLocaleString() + '–' + (page.offset + page.rows.length).toLocaleString() : '0') + ' of ' + page.total.toLocaleString() + ' records' : 'Loading page…'} · Source order</span>
      <Button type="button" variant="secondary" size="compact" disabled={!page || page.next_offset === null}
        onClick={() => { if (page?.next_offset != null) changePage([...history, page.next_offset]) }}>Next</Button>
    </div>
    {current?.error ? <>
      <ErrorBanner message={current.error} />
      <Button type="button" variant="secondary" onClick={() => retry(value => value + 1)}>Retry</Button>
    </> : !page ? <LoadingState label="Loading report page…" /> :
      <div className={'validation-workspace report-inventory report-inventory-fill' + (selected ? ' has-details' : '')}>
        <SourceRowsTable rows={rows} columns={columns} selected={selected} hasSource={page.total_unfiltered > 0}
          topology={false} subsection={section} onSelect={setSelected} />
        {selected && <ReportDetails sourceEvidence={data.source_evidence} row={selected}
          subsection={section} vendor={data.vendor} onNavigateObject={onNavigateObject} onClose={() => setSelected(null)} />}
      </div>}
  </>
}
