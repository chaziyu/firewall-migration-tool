import { useMemo, useState } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { downloadCsvRows } from '../report/presentation/columns'
import type { TsfNetworkRequest, TsfSnapshotGroup, TsfSnapshotRow } from './types'

export function TsfSnapshotTables({
  groups,
  onOpenInExplorer,
  onInvestigate,
}: {
  groups: TsfSnapshotGroup[]
  onOpenInExplorer: (path: string, line: number) => void
  onInvestigate: (request: TsfNetworkRequest) => void
}) {
  const [kind, setKind] = useState('')
  const [sourceIndex, setSourceIndex] = useState(0)
  const group = groups.find((item) => item.Kind === kind) ?? groups[0]
  const columns = useMemo<DataTableColumn<TsfSnapshotRow>[]>(() => {
    if (!group) return []
    const actions: DataTableColumn<TsfSnapshotRow>[] = []
    if (group.Kind === 'Routes' || ['IKE SAs', 'IPsec SAs', 'VPN flows'].includes(group.Kind)) {
      actions.push({
        key: 'investigate', label: 'Investigation', widthPx: 150, sortable: false,
        renderCell: (row) => {
          const fields = row.Fields
          const identifiers = Object.fromEntries(
            ['Gateway', 'Tunnel', 'Tunnel ID', 'Peer'].filter(key => fields[key]).map(key => [key, fields[key]]),
          )
          if (group.Kind === 'VPN flows' && fields.Name) identifiers.Tunnel = fields.Name
          if (fields['Peer IP']) identifiers.Peer = fields['Peer IP']
          const request: TsfNetworkRequest = group.Kind === 'Routes'
            ? { kind: 'route', address: (fields.Destination || '').split('/')[0], router: fields['Virtual router'] || '', source: row.Source }
            : { kind: 'vpn', identifiers, source: row.Source }
          return <Button type="button" variant="secondary" className="button-compact"
            disabled={request.kind === 'route' ? !request.address : !Object.keys(identifiers).length}
            onClick={(event) => { event.stopPropagation(); onInvestigate(request) }}>Investigate</Button>
        },
      })
    }
    return [
      { key: 'Capture', label: 'Capture', widthPx: 74, widthKind: 'short', cellText: (row) => String(row.Capture) },
      ...group.Columns.map((field): DataTableColumn<TsfSnapshotRow> => ({
        key: field,
        label: field,
        widthPx: field === 'ID' || field === 'Tag' ? 76 : 160,
        mono: true,
        cellText: (row) => row.Fields[field] || '—',
        isMuted: (row) => !row.Fields[field],
      })),
      { key: 'Source', label: 'Source', widthPx: 240, mono: true, cellText: (row) => row.Source },
      { key: 'Line', label: 'Line', widthPx: 64, widthKind: 'short', cellText: (row) => String(row.Line) },
      ...actions,
    ]
  }, [group, onInvestigate])

  if (!group) return null
  const source = group.Sources[sourceIndex] ?? group.Sources[0]
  function downloadRows() {
    if (!group) return
    const fields = ['Capture', ...group.Columns, 'Source', 'Line']
    const rows = group.Rows.map((row) => ({
      ...row.Fields, Capture: row.Capture, Source: row.Source, Line: row.Line,
    }))
    downloadCsvRows(fields, rows, 'tsf_snapshot.csv', (field) => field)
  }

  return (
    <section className="tsf-section" aria-label="Captured operational tables">
      <div className="tsf-health-header">
        <div>
          <h4 className="tsf-card-subtitle">Captured operational tables</h4>
          <p className="tsf-muted-note">Offline CLI observations. Select a row to open its source line.</p>
        </div>
        <Button type="button" variant="secondary" className="button-compact" disabled={!group.Rows.length} onClick={downloadRows}>
          Download CSV
        </Button>
      </div>
      <div className="tsf-form-row">
        <label className="tsf-field">
          <span>Table</span>
          <select value={group.Kind} onChange={(event) => { setKind(event.target.value); setSourceIndex(0) }}>
            {groups.map((item) => <option key={item.Kind} value={item.Kind}>{item.Kind}</option>)}
          </select>
        </label>
        {source && (
          <>
            <label className="tsf-field tsf-field-grow">
              <span>Captured command</span>
              <select value={sourceIndex < group.Sources.length ? sourceIndex : 0} onChange={(event) => setSourceIndex(Number(event.target.value))}>
                {group.Sources.map((item, index) => (
                  <option key={`${item.Source}:${item.Line}`} value={index}>{index + 1} · {item.Source} · line {item.Line}</option>
                ))}
              </select>
            </label>
            <div className="tsf-field-action">
              <Button type="button" variant="secondary" onClick={() => onOpenInExplorer(source.Source, source.Line)}>Open source</Button>
            </div>
          </>
        )}
      </div>
      <p className="tsf-muted-note">
        {group.Command} · {group.Captures} capture(s) · {group.Rows.length} parsed row(s).
        {group.Omitted > 0 && ` ${group.Omitted} additional parsed row(s) exceed the display limit.`}
        {group.Unparsed > 0 && ` ${group.Unparsed} line(s) under recognized tables could not be parsed.`}
        {group.Captures > group.Sources.length && ` Source links show the first ${group.Sources.length} captures.`}
      </p>
      {group.Rows.length ? (
        <DataTable
          columns={columns}
          rows={group.Rows}
          ariaLabel={`Captured ${group.Kind}`}
          wrapClassName="tsf-health-table"
          resizable
          totalCount={group.Rows.length}
          rowKey={(row) => `${row.Source}:${row.Line}`}
          onRowClick={(row) => onOpenInExplorer(row.Source, row.Line)}
        />
      ) : <p className="tsf-muted-note">No supported rows were found. Open the captured command to inspect the original output.</p>}
    </section>
  )
}
