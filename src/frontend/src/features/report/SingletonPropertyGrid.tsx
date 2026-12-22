import { useMemo, useState } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { KeyValueGrid } from '../../components/common/KeyValueGrid'
import { estimateColumnWidthPx, fieldLabel } from './presentation/columns'
import { singletonPropertyGroups, type SingletonTableGroup } from './presentation/singleton'
import { inventoryCellTone, inventoryDisplayText, isMonoColumn, type ReportRow } from './reportFormatting'

const POSITIVE_BOOLEAN_VALUE = /^(yes|true|enable|enabled|on)$/i

function SingletonSubTable({ table, subsection }: { table: SingletonTableGroup; subsection: string }) {
  const [sortCol, setSortCol] = useState<string | null>(null)
  const [sortAsc, setSortAsc] = useState(true)

  const columns = useMemo<DataTableColumn<Record<string, string>>[]>(
    () =>
      table.columns.map((col) => {
        const label = fieldLabel(col)
        return {
          key: col,
          label,
          mono: isMonoColumn(col),
          sortable: true,
          widthPx: estimateColumnWidthPx(col, table.rows, { label, flatStatus: true }),
          cellText: (entry) => entry[col] || '—',
          isMuted: (entry) => !entry[col] || entry[col] === '—',
          renderCell: (entry, _idx, text) => {
            const tone = inventoryCellTone(col, entry[col], subsection)
            const shown = inventoryDisplayText(col, entry[col], subsection, text)
            return tone ? <span className={`inventory-tone-${tone}`}>{shown}</span> : shown
          },
        }
      }),
    [table.columns, table.rows, subsection],
  )

  const sortedRows = useMemo(() => {
    if (!sortCol) return table.rows
    return [...table.rows].sort((a, b) => {
      const av = a[sortCol] ?? ''
      const bv = b[sortCol] ?? ''
      const cmp = av.localeCompare(bv, undefined, { numeric: true, sensitivity: 'base' })
      return sortAsc ? cmp : -cmp
    })
  }, [table.rows, sortCol, sortAsc])

  return (
    <section className="fw-singleton-card fw-singleton-table-card" aria-label={table.title}>
      <h4 className="fw-singleton-title">{table.title}</h4>
      <DataTable
        rows={sortedRows}
        columns={columns}
        rowKey={(_, idx) => `${table.key}-${idx}`}
        resizable
        sortCol={sortCol}
        sortAsc={sortAsc}
        onSort={(col) => {
          if (sortCol === col) {
            setSortAsc((prev) => !prev)
          } else {
            setSortCol(col)
            setSortAsc(true)
          }
        }}
        ariaLabel={table.title}
        wrapClassName="fw-singleton-datatable-wrap"
      />
    </section>
  )
}

export function SingletonPropertyGrid({
  row,
  subsection = '',
  vendor = '',
}: {
  row: ReportRow
  subsection?: string
  vendor?: string
}) {
  const { groups, tables, metadataFields, emptyFields } = singletonPropertyGroups(row, subsection, vendor)

  if (!groups.length && !tables.length && !metadataFields.length && !emptyFields.length) {
    return <p className="report-empty">No reported settings in this subsection.</p>
  }

  return (
    <div className="fw-singleton-grid-wrap">
      {groups.length > 0 && (
        <div className="fw-singleton-cards-grid">
          {groups.map((group) => {
            const hasWideField = group.fields.some((field) => field.wide)
            const isWide = Boolean(group.isBooleanGroup) || group.fields.length > 3 || hasWideField
            return (
              <section
                key={group.title}
                className={isWide ? 'fw-singleton-card fw-singleton-card-wide' : 'fw-singleton-card'}
                aria-label={group.title}
              >
                <h4 className="fw-singleton-title">{group.title}</h4>
                {group.isBooleanGroup ? (
                  <div className="fw-singleton-flag-list">
                    {group.fields.map((field) => {
                      const rawIsPositive = POSITIVE_BOOLEAN_VALUE.test(field.value.trim())
                      const isDisableFlag = /^disable[\s_-]+/i.test(field.key) || /^disable[\s-]+/i.test(field.label)
                      const displayLabel = isDisableFlag
                        ? field.label.replace(/^disable[\s-]+/i, '')
                        : field.label
                      const isOn = isDisableFlag ? !rawIsPositive : rawIsPositive
                      const displayValue = isDisableFlag
                        ? (rawIsPositive ? 'Disabled' : 'Enabled')
                        : inventoryDisplayText('status', field.value, subsection, field.value)
                      return (
                        <span key={field.key} className="fw-singleton-flag-item">
                          <span className="fw-singleton-flag-label">{displayLabel}</span>
                          <span className={isOn ? 'fw-singleton-flag-value-on' : 'fw-singleton-flag-value-off'}>
                            {displayValue}
                          </span>
                        </span>
                      )
                    })}
                  </div>
                ) : (
                  <KeyValueGrid bordered
                    className={isWide ? 'fw-singleton-kv fw-singleton-kv-wide' : 'fw-singleton-kv'}
                    items={group.fields.map((field) => ({
                      label: field.label,
                      value: (() => {
                        const tone = inventoryCellTone(field.key, field.value, subsection)
                        const shown = inventoryDisplayText(field.key, field.value, subsection, field.value)
                        return tone ? <span className={`inventory-tone-${tone}`}>{shown}</span> : shown
                      })(),
                      mono: field.mono,
                      wide: field.wide,
                    }))}
                  />
                )}
              </section>
            )
          })}
        </div>
      )}

      {tables.map((table) => (
        <SingletonSubTable key={table.key} table={table} subsection={subsection} />
      ))}

      {metadataFields.length > 0 && (
        <details className="ui-collapsible fw-singleton-empty-details">
          <summary className="ui-collapsible-summary">
            <span className="fw-singleton-empty-heading">
              <span className="fw-singleton-empty-caret" aria-hidden="true">▸</span>
              Source &amp; scope metadata
            </span>
            <span className="ui-collapsible-meta">
              {metadataFields.length} {metadataFields.length === 1 ? 'field' : 'fields'}
            </span>
          </summary>
          <div className="ui-collapsible-body">
            <KeyValueGrid bordered
              className="fw-singleton-kv fw-singleton-kv-wide"
              items={metadataFields.map((field) => ({
                label: field.label,
                value: field.value,
                mono: field.mono,
              }))}
            />
          </div>
        </details>
      )}

      {emptyFields.length > 0 && (
        <details className="ui-collapsible fw-singleton-empty-details">
          <summary className="ui-collapsible-summary">
            <span className="fw-singleton-empty-heading">
              <span className="fw-singleton-empty-caret" aria-hidden="true">▸</span>
              Unreported fields
            </span>
            <span className="ui-collapsible-meta">{emptyFields.length} {emptyFields.length === 1 ? 'field' : 'fields'}</span>
          </summary>
          <div className="ui-collapsible-body">
            <div className="fw-singleton-empty-list">
              {emptyFields.map((key) => (
                <span key={key} className="inventory-tone-muted">
                  {fieldLabel(key)}
                </span>
              ))}
            </div>
          </div>
        </details>
      )}
    </div>
  )
}
