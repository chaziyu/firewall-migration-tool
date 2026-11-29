import { KeyValueGrid } from '../../components/common/KeyValueGrid'
import { fieldLabel, isMonoColumn, singletonPropertyGroups, type ReportRow } from './reportPresentation'

export function SingletonPropertyGrid({
  row,
  subsection = '',
  vendor = '',
}: {
  row: ReportRow
  subsection?: string
  vendor?: string
}) {
  const { groups, tables, emptyFields } = singletonPropertyGroups(row, subsection, vendor)

  if (!groups.length && !tables.length && !emptyFields.length) {
    return <p className="report-empty">No reported settings in this subsection.</p>
  }

  return (
    <div className="fw-singleton-grid-wrap">
      {groups.map((group) => (
        <section key={group.title} className="fw-singleton-card" aria-label={group.title}>
          <h4 className="fw-singleton-title">{group.title}</h4>
          <KeyValueGrid
            className="fw-singleton-kv"
            items={group.fields.map((field) => ({
              label: field.label,
              value: field.value,
              mono: field.mono,
            }))}
          />
        </section>
      ))}

      {tables.map((table) => (
        <section key={table.key} className="fw-singleton-card" aria-label={table.title}>
          <h4 className="fw-singleton-title">{table.title}</h4>
          <div className="fw-singleton-subtable-wrap">
            <table className="fw-singleton-subtable">
              <thead>
                <tr>
                  {table.columns.map((col) => (
                    <th key={col} scope="col">{fieldLabel(col)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {table.rows.map((entry, idx) => (
                  <tr key={idx}>
                    {table.columns.map((col) => (
                      <td key={col} className={isMonoColumn(col) ? 'fw-cell-mono' : undefined}>
                        {entry[col] || '—'}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ))}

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
                <span key={key} className="fw-badge fw-badge-muted">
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
