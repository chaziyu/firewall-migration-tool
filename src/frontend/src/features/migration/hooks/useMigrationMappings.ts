import { useMemo, useState } from 'react'
import { groupUnifiedFields } from '../adapters/normalization'
import { isFieldEdited, rowFields, type RowFilter } from '../presentation/workflowHelpers'
import type { UnifiedPreparedState } from '../adapters/contracts'

export function useMigrationMappings(
  prepared: UnifiedPreparedState | null,
  matchValues: Record<string, string>,
  setMatchValues: (next: Record<string, string> | ((prev: Record<string, string>) => Record<string, string>)) => void,
  initialAutoValues: Record<string, string>,
) {
  const [searchQuery, setSearchQuery] = useState('')
  const [rowFilter, setRowFilter] = useState<RowFilter>('all')

  const grouped = useMemo(
    () => groupUnifiedFields(prepared?.fields ?? []),
    [prepared?.fields],
  )

  const missingCount = useMemo(
    () => (prepared?.fields ?? []).filter((field) => field.required !== false && !(matchValues[field.key] ?? '').trim()).length,
    [prepared?.fields, matchValues],
  )

  const editedCount = useMemo(
    () => (prepared?.fields ?? []).filter((field) => isFieldEdited(field, matchValues, initialAutoValues)).length,
    [prepared?.fields, matchValues, initialAutoValues],
  )

  const hasScopeColumn = useMemo(
    () => grouped.mappingRows.some((row) => Boolean(row.scope)),
    [grouped.mappingRows],
  )

  const rowCounts = useMemo(() => {
    let missing = 0
    let edited = 0
    for (const row of grouped.mappingRows) {
      const fields = rowFields(row)
      if (fields.some((field) => !(matchValues[field.key] ?? '').trim())) missing += 1
      if (fields.some((field) => isFieldEdited(field, matchValues, initialAutoValues))) edited += 1
    }
    return { total: grouped.mappingRows.length, missing, edited }
  }, [grouped.mappingRows, matchValues, initialAutoValues])

  const filteredRows = useMemo(() => {
    const query = searchQuery.trim().toLowerCase()
    return grouped.mappingRows.filter((row) => {
      const fields = rowFields(row)
      const isRowMissing = fields.some((field) => !(matchValues[field.key] ?? '').trim())
      const isRowEdited = fields.some((field) => isFieldEdited(field, matchValues, initialAutoValues))
      if (rowFilter === 'missing' && !isRowMissing) return false
      if (rowFilter === 'edited' && !isRowEdited) return false
      if (!query) return true
      if (row.sourceName.toLowerCase().includes(query)) return true
      if (row.scope?.toLowerCase().includes(query)) return true
      return fields.some((field) => (matchValues[field.key] ?? '').toLowerCase().includes(query))
    })
  }, [grouped.mappingRows, matchValues, initialAutoValues, rowFilter, searchQuery])

  function handleResetDefaults() {
    setMatchValues(previous => ({ ...initialAutoValues, ...(previous.__planning_scope ? { __planning_scope: previous.__planning_scope } : {}) }))
    setRowFilter('all')
    setSearchQuery('')
  }

  function resetMappingFilters() {
    setSearchQuery('')
    setRowFilter('all')
  }

  return {
    searchQuery,
    setSearchQuery,
    rowFilter,
    setRowFilter,
    grouped,
    missingCount,
    editedCount,
    hasScopeColumn,
    rowCounts,
    filteredRows,
    handleResetDefaults,
    resetMappingFilters,
  }
}
