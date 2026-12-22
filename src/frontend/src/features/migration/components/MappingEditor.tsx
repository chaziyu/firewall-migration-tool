import { StatusText } from '../../../components/common/StatusText'
import { Button } from '../../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { isFieldEdited, rowFields, type RowFilter } from '../presentation/workflowHelpers'
import type {
  UnifiedMappingColumn,
  UnifiedMappingRow,
  UnifiedMatchField,
  UnifiedPreparedState,
} from '../adapters/contracts'
import styles from '../UnifiedMigrationWorkflow.module.css'

interface MappingEditorProps {
  section?: 'mappings' | 'settings'
  prepared: UnifiedPreparedState
  globalFields: UnifiedMatchField[]
  mappingColumns: UnifiedMappingColumn[]
  mappingRows: UnifiedMappingRow[]
  filteredRows: UnifiedMappingRow[]
  hasScopeColumn: boolean
  matchValues: Record<string, string>
  initialAutoValues: Record<string, string>
  missingCount: number
  editedCount: number
  rowCounts: { total: number; missing: number; edited: number }
  searchQuery: string
  rowFilter: RowFilter
  onSearchChange: (value: string) => void
  onRowFilterChange: (filter: RowFilter) => void
  onFieldChange: (key: string, value: string) => void
  onResetDefaults: () => void
  onClearFilters: () => void
}

export function MappingEditor({
  section,
  prepared,
  globalFields,
  mappingColumns,
  mappingRows,
  filteredRows,
  hasScopeColumn,
  matchValues,
  initialAutoValues,
  editedCount,
  rowCounts,
  searchQuery,
  rowFilter,
  onSearchChange,
  onRowFilterChange,
  onFieldChange,
  onResetDefaults,
  onClearFilters,
}: MappingEditorProps) {

  function renderFieldControl(field: UnifiedMatchField, compact = false) {
    const value = matchValues[field.key] ?? ''
    const isMissing = !value.trim()
    const isEdited = isFieldEdited(field, matchValues, initialAutoValues)
    const inputClass = [
      styles.input,
      compact ? styles.inputCompact : '',
      isMissing ? styles.inputMissing : isEdited ? styles.inputEdited : '',
    ].filter(Boolean).join(' ')

    if (field.choices?.length) {
      return (
        <select
          title={field.suggestionReason ?? (field.autoFilled ? 'Suggested value — verify against the target' : undefined)}
          className={inputClass}
          aria-label={field.label}
          value={value}
          onChange={(e) => onFieldChange(field.key, e.target.value)}
        >
          <option value="">Select…</option>
          {field.choices.map((choice) => (
            <option key={choice} value={choice}>{choice}</option>
          ))}
        </select>
      )
    }

    return (
      <input
        title={field.suggestionReason ?? (field.autoFilled ? 'Suggested value — verify against the target' : undefined)}
        className={inputClass}
        type="text"
        aria-label={field.label}
        placeholder={field.placeholder ?? 'Enter value'}
        value={value}
        onChange={(e) => onFieldChange(field.key, e.target.value)}
      />
    )
  }

  const tableColumns: DataTableColumn<UnifiedMappingRow>[] = [
    { key: 'sourceName', label: 'Source', widthPx: 180, mono: true },
    ...(hasScopeColumn ? [{ key: 'scope', label: 'Scope', widthPx: 100 }] : []),
    ...mappingColumns.map(col => ({ key: col.role, label: col.label, widthPx: 190,
      cellText: (row: UnifiedMappingRow) => { const field = row.fields[col.role]; return field ? matchValues[field.key] ?? '' : '—' },
      renderCell: (row: UnifiedMappingRow) => { const field = row.fields[col.role]; return field ? renderFieldControl(field, true) : '—' },
    })),
    { key: 'status', label: 'Status', widthPx: 110, renderCell: row => {
      const fields = rowFields(row)
      const missing = fields.some(field => !(matchValues[field.key] ?? '').trim())
      const edited = fields.some(field => isFieldEdited(field, matchValues, initialAutoValues))
      return <StatusText tone={missing ? 'warn' : edited ? 'neutral' : 'muted'}>{missing ? 'Missing' : edited ? 'Edited' : 'Suggested'}</StatusText>
    } },
  ]

  return (
    <>
      {section !== 'mappings' && globalFields.length > 0 && (
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div>
              <h4 className={styles.cardTitle}>Target settings</h4>

            </div>
            {section === 'settings' ? <Button type="button" variant="secondary" size="compact" disabled={editedCount === 0} onClick={onResetDefaults}>Reset all defaults</Button> : <StatusText tone="neutral">{globalFields.length} settings</StatusText>}
          </div>
          <div className={styles.globalGrid}>
            {globalFields.map((field) => (
              <label key={field.key} className={styles.globalField}>
                <span className={styles.fieldLabel}>{field.label}</span>
                {field.scope && <span className={styles.fieldScope}>Scope: {field.scope}</span>}
                {renderFieldControl(field)}
              </label>
            ))}
          </div>
        </div>
      )}

      {section !== 'settings' && mappingRows.length > 0 && (
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div>
              <h4 className={styles.cardTitle}>
                Interface &amp; Zone Mappings ({mappingRows.length})
              </h4>
              <p className={styles.muted}>Verify mappings against the target. Unmapped dependencies remain excluded from partial exports.</p>
            </div>
            <StatusText tone={rowCounts.missing > 0 ? 'warn' : 'neutral'}>
              {rowCounts.missing ? `${rowCounts.missing} rows need input` : 'Review suggestions'}
            </StatusText>
          </div>

          <FilterToolbar query={searchQuery} onQueryChange={onSearchChange} placeholder="Filter mappings…" resultCount={filteredRows.length} totalCount={mappingRows.length}
            filters={<select className={styles.categorySelect} aria-label="Mapping status" value={rowFilter} onChange={e => onRowFilterChange(e.target.value as RowFilter)}>
              <option value="all">All ({rowCounts.total})</option>
              <option value="missing">Missing ({rowCounts.missing})</option>
              <option value="edited">Edited ({rowCounts.edited})</option>
            </select>}
            actions={<>
              <Button type="button" size="compact" variant="secondary" disabled={editedCount === 0} onClick={onResetDefaults}>Reset all defaults</Button>
              {filteredRows.length === 0 && <Button type="button" size="compact" variant="secondary" onClick={onClearFilters}>Clear filters</Button>}
            </>} />
          <DataTable rows={filteredRows} columns={tableColumns} rowKey={row => row.id} ariaLabel="Interface and zone mappings"
            resizable virtualThreshold={Number.POSITIVE_INFINITY} tableClassName={styles.editableTable} resetKey={JSON.stringify([searchQuery, rowFilter])}
            emptyMessage="No mappings match the current filter." />

          <div className={styles.footerRow}>
            <span className={styles.muted}>
              {prepared.fields.length} total fields · {editedCount} edited
            </span>
          </div>
        </div>
      )}

      {((section === 'mappings' && mappingRows.length === 0) || (section === undefined && globalFields.length === 0 && mappingRows.length === 0)) && (
        <div className={styles.card}>
          <div className={styles.footerRow}>
            <span className={styles.muted}>No additional mapping inputs. Review the prepared configuration before generating the export.</span>
          </div>
        </div>
      )}
    </>
  )
}
