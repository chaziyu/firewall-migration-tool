import { useMemo, useState } from 'react'
import { buildConvertedSectionTables } from '../migrationResultTables'
import { filterResultItems, type ResultTab } from '../presentation/workflowHelpers'
import type { UnifiedConversionResult } from '../unifiedMigrationAdapter'

export function useMigrationResults(result: UnifiedConversionResult | null) {
  const [resultTab, setResultTab] = useState<ResultTab>('converted')
  const [selectedSectionCategory, setSelectedSectionCategory] = useState('')
  const [resultSearch, setResultSearch] = useState('')
  const [resultCategory, setResultCategory] = useState('')

  const convertedSections = useMemo(
    () => buildConvertedSectionTables(result?.convertedItems ?? []),
    [result?.convertedItems],
  )

  const activeSection = useMemo(
    () => convertedSections.find((sec) => sec.category === selectedSectionCategory) ?? convertedSections[0] ?? null,
    [convertedSections, selectedSectionCategory],
  )

  const filteredSectionRows = useMemo(() => {
    if (!activeSection) return []
    const q = resultSearch.trim().toLowerCase()
    if (!q) return activeSection.rows
    return activeSection.rows.filter((row) => row.searchText.includes(q))
  }, [activeSection, resultSearch])

  const excludedItems = useMemo(() => result?.excludedItems ?? [], [result?.excludedItems])

  const excludedCategories = useMemo(() => {
    const seen = new Set<string>()
    for (const item of excludedItems) seen.add(item.category)
    return [...seen].sort((a, b) => a.localeCompare(b))
  }, [excludedItems])

  const filteredExcludedItems = useMemo(
    () => filterResultItems(excludedItems, resultSearch, resultCategory),
    [excludedItems, resultSearch, resultCategory],
  )

  function switchResultTab(nextTab: ResultTab) {
    setResultTab(nextTab)
    setResultSearch('')
    setResultCategory('')
  }

  function resetResultState() {
    setResultTab('converted')
    setSelectedSectionCategory('')
    setResultSearch('')
    setResultCategory('')
  }

  return {
    resultTab,
    switchResultTab,
    selectedSectionCategory,
    setSelectedSectionCategory,
    resultSearch,
    setResultSearch,
    resultCategory,
    setResultCategory,
    convertedSections,
    activeSection,
    filteredSectionRows,
    excludedItems,
    excludedCategories,
    filteredExcludedItems,
    resetResultState,
  }
}
