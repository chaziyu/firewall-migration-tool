import { useMemo, useState, type ReactNode } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import tableStyles from '../../components/common/DataTable.module.css'
import { useInspectorDialog } from '../../components/common/useInspectorDialog'
import drawerStyles from '../../components/common/InspectorDrawer.module.css'
import './ReportDetails.css'

function fieldText<T extends object>(row: T, col: DataTableColumn<T>): string {
  if (col.cellText) return col.cellText(row)
  const value = (row as Record<string, unknown>)[col.key]
  return value == null || value === '' ? '—' : String(value)
}

function AuditRecordDetails<T extends object>({ row, columns, title, onClose, renderDetails }: {
  row: T
  columns: DataTableColumn<T>[]
  title: string
  onClose: () => void
  renderDetails?: (row: T) => ReactNode
}) {
  const { mobile, resizing, dialogProps, resizeHandleProps } = useInspectorDialog({ onClose, resetKey: row })
  return <dialog {...dialogProps} className={`report-details fw-inspector-drawer${mobile ? ' report-details-mobile' : ''}${resizing ? ` ${drawerStyles.resizing}` : ''}`} aria-label={title}>
    {resizeHandleProps && <button {...resizeHandleProps} className={drawerStyles.resizeHandle} />}
    <div className="finding-inspector-header">
      <div className="fw-drawer-title-block"><h3>{title}</h3></div>
      <Button data-close type="button" variant="secondary" size="compact" iconOnly onClick={onClose} aria-label="Close details" title="Close (Esc)">×</Button>
    </div>
    <div className="finding-inspector-content" tabIndex={0}>
      {renderDetails ? renderDetails(row) : <dl className="audit-record-fields">
        {columns.map(col => <div key={col.key}>
          <dt>{col.label}</dt>
          <dd className={col.mono ? 'fw-cell-mono' : undefined}>{fieldText(row, col)}</dd>
        </div>)}
      </dl>}
    </div>
  </dialog>
}

export function AuditRecordTable<T extends object>({ rows, columns, hiddenColumnKeys, identityKey, ariaLabel, totalCount, emptyMessage, renderDetails }: {
  rows: T[]
  columns: DataTableColumn<T>[]
  hiddenColumnKeys?: string[]
  identityKey: string
  ariaLabel: string
  totalCount: number
  emptyMessage?: string
  renderDetails?: (row: T) => ReactNode
}) {
  const [selected, setSelected] = useState<T | null>(null)
  const current = selected && rows.includes(selected) ? selected : null
  if (selected && !current) setSelected(null)

  // A visible identity link provides keyboard access to the complete record.
  // Keep the original column order, including severity/status as the first field.
  const tableColumns = useMemo(() => columns.filter((column, index) => index === 0 || column.key === identityKey || !hiddenColumnKeys?.includes(column.key)).map((column, index) => {
    const col = index === 0 ? { ...column, customIdentityCell: true } : column
    if (column.key !== identityKey) return col
    return {
      ...col,
      renderCell: (row: T, _index: number, text: string) => <button
        type="button"
        className={`${tableStyles.identityBtn} ${tableStyles.wrapCell}`}
        aria-label={`View details for ${text}`}
        onClick={event => { event.stopPropagation(); setSelected(row) }}
      >{text}</button>,
    }
  }), [columns, hiddenColumnKeys, identityKey])

  return <>
    <DataTable layout="fill" rows={rows} columns={tableColumns}
      rowKey={(_row, index) => index}
      resizable ariaLabel={ariaLabel}
      selectedRow={current} onRowClick={setSelected}
      totalCount={totalCount}
      emptyMessage={emptyMessage}
      resetKey={ariaLabel}
    />
    {current && <AuditRecordDetails row={current} columns={columns}
      title={`${ariaLabel}: ${fieldText(current, columns.find(col => col.key === identityKey) ?? columns[0])}`}
      onClose={() => setSelected(null)} renderDetails={renderDetails} />}
  </>
}
