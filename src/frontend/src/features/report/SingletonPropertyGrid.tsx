import { useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { PropertyTable } from '../../components/common/PropertyTable'
import { estimateColumnWidthPx, fieldLabel } from './presentation/columns'
import { singletonPropertyGroups, singletonDisplayValue, type SingletonPropertyField, type SingletonPropertyGroup, type SingletonTableGroup } from './presentation/singleton'
import { inventoryCellTone, isMonoColumn, type ReportRow } from './reportFormatting'

type RenderPropertyValue = (field: SingletonPropertyField, value: string) => ReactNode

export function PropertyList({ fields, subsection, booleanGroup = false, renderValue }: {
  fields: SingletonPropertyField[]; subsection: string; booleanGroup?: boolean; renderValue?: RenderPropertyValue
}) {
  return <PropertyTable items={fields.map(field => {
    const display = singletonDisplayValue(field, subsection, booleanGroup)
    return { key: field.key, label: display.label, value: renderValue ? renderValue(field, display.value) : display.value,
      mono: field.mono, wide: field.wide }
  })} />
}

export function SingletonPropertyCards({ groups, subsection, renderValue }: {
  groups: SingletonPropertyGroup[]; subsection: string; renderValue?: RenderPropertyValue
}) {
  return <div className="fw-singleton-cards-grid">
    {groups.map(group => <section key={group.title} className="fw-singleton-card" aria-label={group.title}>
      <h4 className="fw-singleton-title">{group.title}</h4>
      <PropertyList fields={group.fields} subsection={subsection} booleanGroup={group.isBooleanGroup} renderValue={renderValue} />
    </section>)}
  </div>
}

function SingletonSubTable({ table, subsection, vendor }: { table: SingletonTableGroup; subsection: string; vendor: string }) {
  const [sortCol, setSortCol] = useState<string | null>(null)
  const [sortAsc, setSortAsc] = useState(true)

  const columns = useMemo<DataTableColumn<Record<string, string>>[]>(
    () =>
      table.columns.map((col) => {
        const label = fieldLabel(col, subsection, vendor)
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
            const shown = singletonDisplayValue({ key: col, label, value: entry[col] ?? text, mono: isMonoColumn(col) }, subsection).value
            return tone ? <span className={`inventory-tone-${tone}`}>{shown}</span> : shown
          },
        }
      }),
    [table.columns, table.rows, subsection, vendor],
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
        layout="flow"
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
      {groups.length > 0 && <SingletonPropertyCards groups={groups} subsection={subsection} />}

      {tables.map((table) => (
        <SingletonSubTable key={table.key} table={table} subsection={subsection} vendor={vendor} />
      ))}

      {metadataFields.length > 0 && (
        <details className="ui-collapsible fw-singleton-empty-details">
          <summary className="ui-collapsible-summary">
            <span className="fw-singleton-empty-heading">
              <span className="fw-singleton-empty-caret" aria-hidden="true">▸</span>
              Technical metadata
            </span>
            <span className="ui-collapsible-meta">
              {metadataFields.length} {metadataFields.length === 1 ? 'field' : 'fields'}
            </span>
          </summary>
          <div className="ui-collapsible-body">
            <PropertyList fields={metadataFields} subsection={subsection} />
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
                  {fieldLabel(key, subsection, vendor)}
                </span>
              ))}
            </div>
          </div>
        </details>
      )}
    </div>
  )
}
