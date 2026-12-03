import { KeyValueGrid } from '../../components/common/KeyValueGrid'
import { fieldLabel, isMonoColumn, singletonPropertyGroups, type ReportRow } from './reportPresentation'

const POSITIVE_BOOLEAN_VALUE = /^(yes|true|enable|enabled|on)$/i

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
            const isWide = Boolean(group.isBooleanGroup) || group.fields.length > 3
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
                      const isOn = POSITIVE_BOOLEAN_VALUE.test(field.value.trim())
                      return (
                        <span key={field.key} className="fw-singleton-flag-pill">
                          <span className="fw-singleton-flag-label">{field.label}</span>
                          <span className={isOn ? 'fw-singleton-flag-value-on' : 'fw-singleton-flag-value-off'}>
                            {field.value}
                          </span>
                        </span>
                      )
                    })}
                  </div>
                ) : (
                  <KeyValueGrid
                    className={isWide ? 'fw-singleton-kv fw-singleton-kv-wide' : 'fw-singleton-kv'}
                    items={group.fields.map((field) => ({
                      label: field.label,
                      value: field.value,
                      mono: field.mono,
                    }))}
                  />
                )}
              </section>
            )
          })}
        </div>
      )}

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
            <KeyValueGrid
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
