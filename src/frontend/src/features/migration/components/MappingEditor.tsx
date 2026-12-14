import { Badge } from '../../../components/common/Badge'
import { Button } from '../../../components/common/Button'
import { isFieldEdited, rowFields, type RowFilter } from '../presentation/workflowHelpers'
import type {
  UnifiedMappingColumn,
  UnifiedMappingRow,
  UnifiedMatchField,
  UnifiedPairMeta,
  UnifiedPreparedState,
} from '../unifiedMigrationAdapter'
import styles from '../UnifiedMigrationWorkflow.module.css'

interface MappingEditorProps {
  activeMeta: UnifiedPairMeta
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
  onConvertClick: () => void
}

export function MappingEditor({
  activeMeta,
  prepared,
  globalFields,
  mappingColumns,
  mappingRows,
  filteredRows,
  hasScopeColumn,
  matchValues,
  initialAutoValues,
  missingCount,
  editedCount,
  rowCounts,
  searchQuery,
  rowFilter,
  onSearchChange,
  onRowFilterChange,
  onFieldChange,
  onResetDefaults,
  onClearFilters,
  onConvertClick,
}: MappingEditorProps) {
  const missingRequired = missingCount > 0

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
        className={inputClass}
        type="text"
        aria-label={field.label}
        placeholder={field.placeholder ?? 'Enter value'}
        value={value}
        onChange={(e) => onFieldChange(field.key, e.target.value)}
      />
    )
  }

  return (
    <>
      {globalFields.length > 0 && (
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div>
              <h4 className={styles.cardTitle}>1. Target Environment</h4>
              <p className={styles.muted}>
                Global target context and baseline settings applied to the converted configuration.
              </p>
            </div>
            <Badge variant="info">{globalFields.length} settings</Badge>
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

      {mappingRows.length > 0 && (
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div>
              <h4 className={styles.cardTitle}>
                {globalFields.length > 0 ? '2. ' : ''}Interface &amp; Zone Mappings ({mappingRows.length})
              </h4>
              <p className={styles.muted}>
                Each source interface is grouped into one row with vendor-conventional defaults pre-filled.
              </p>
            </div>
            <Badge variant={missingRequired ? 'warn' : 'info'}>
              {missingRequired ? `${rowCounts.missing} rows need input` : 'Auto-filled · Editable'}
            </Badge>
          </div>

          <div className={styles.toolbar}>
            <input
              type="search"
              className={styles.searchInput}
              aria-label="Filter mappings"
              placeholder="Filter by source, target, or scope…"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
            />
            <div className={styles.filterGroup} role="group" aria-label="Mapping filter">
              <button
                type="button"
                className={`${styles.filterPill} ${rowFilter === 'all' ? styles.filterPillActive : ''}`}
                onClick={() => onRowFilterChange('all')}
              >
                All ({rowCounts.total})
              </button>
              <button
                type="button"
                className={`${styles.filterPill} ${rowFilter === 'missing' ? styles.filterPillActive : ''}`}
                onClick={() => onRowFilterChange('missing')}
              >
                Missing ({rowCounts.missing})
              </button>
              <button
                type="button"
                className={`${styles.filterPill} ${rowFilter === 'edited' ? styles.filterPillActive : ''}`}
                onClick={() => onRowFilterChange('edited')}
              >
                Edited ({rowCounts.edited})
              </button>
            </div>
            <Button
              type="button"
              variant="secondary"
              size="compact"
              disabled={editedCount === 0}
              onClick={onResetDefaults}
            >
              Reset defaults
            </Button>
          </div>

          {filteredRows.length === 0 ? (
            <div className={styles.emptyState}>
              <p className={styles.muted}>No mappings match the current filter.</p>
              <Button
                type="button"
                variant="secondary"
                size="compact"
                onClick={onClearFilters}
              >
                Clear filters
              </Button>
            </div>
          ) : (
            <div className={styles.tableScroll}>
              <table className={styles.mappingTable}>
                <thead>
                  <tr>
                    <th scope="col">Source</th>
                    {hasScopeColumn && <th scope="col">Scope</th>}
                    {mappingColumns.map((col) => (
                      <th key={col.role} scope="col">{col.label}</th>
                    ))}
                    <th scope="col">Status</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredRows.map((row) => {
                    const fields = rowFields(row)
                    const rowMissing = fields.some((field) => !(matchValues[field.key] ?? '').trim())
                    const rowEdited = fields.some((field) => isFieldEdited(field, matchValues, initialAutoValues))
                    return (
                      <tr key={row.id}>
                        <td className={styles.sourceCell}>{row.sourceName}</td>
                        {hasScopeColumn && <td className={styles.scopeCell}>{row.scope ?? '—'}</td>}
                        {mappingColumns.map((col) => {
                          const field = row.fields[col.role]
                          return (
                            <td key={col.role} className={styles.controlCell}>
                              {field ? renderFieldControl(field, true) : <span className={styles.muted}>—</span>}
                            </td>
                          )
                        })}
                        <td className={styles.statusCell}>
                          <Badge variant={rowMissing ? 'warn' : rowEdited ? 'info' : 'allow'}>
                            {rowMissing ? 'Missing' : rowEdited ? 'Edited' : 'Auto'}
                          </Badge>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}

          <div className={styles.footerRow}>
            <span className={styles.muted}>
              {prepared.fields.length} total fields · {editedCount} edited
            </span>
            <Button
              type="button"
              disabled={missingRequired}
              onClick={onConvertClick}
            >
              Convert to {activeMeta.targetLabel}
            </Button>
          </div>
        </div>
      )}

      {globalFields.length === 0 && mappingRows.length === 0 && (
        <div className={styles.card}>
          <div className={styles.footerRow}>
            <span className={styles.muted}>All required target mappings were resolved automatically.</span>
            <Button type="button" onClick={onConvertClick}>
              Convert to {activeMeta.targetLabel}
            </Button>
          </div>
        </div>
      )}
    </>
  )
}
