import { useMemo, useRef, useState } from 'react'
import { reviewClassification } from '../adapters/normalization'
import { configurationExport } from '../migrationWorkbook'
import { StatusText } from '../../../components/common/StatusText'
import { Button } from '../../../components/common/Button'
import { ToolbarDisclosure } from '../../../components/templates/ToolbarDisclosure'
import { TabBar } from '../../../components/templates/TabBar'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import type { ResultSectionTable, ResultTableRow } from '../migrationResultTables'
import { actionBadgeVariant, migrationStatusTone, type ResultTab } from '../presentation/workflowHelpers'
import type {
  UnifiedConversionResult,
  UnifiedPairMeta,
  UnifiedPreparedState,
  UnifiedResultItem,
} from '../adapters/contracts'
import styles from '../UnifiedMigrationWorkflow.module.css'

interface ConversionResultsProps {
  activePairId: string
  activeMeta: UnifiedPairMeta
  prepared: UnifiedPreparedState | null
  result: UnifiedConversionResult
  downloadingId: string | null
  copiedOutput: boolean
  resultTab: ResultTab
  convertedSections: ResultSectionTable[]
  activeSection: ResultSectionTable | null
  filteredSectionRows: ResultTableRow[]
  excludedItems: UnifiedResultItem[]
  excludedCategories: string[]
  filteredExcludedItems: UnifiedResultItem[]
  resultSearch: string
  resultCategory: string
  onSwitchResultTab: (tab: ResultTab) => void
  onSelectSectionCategory: (category: string) => void
  onResultSearchChange: (value: string) => void
  onResultCategoryChange: (value: string) => void
  onExport: (kind: 'configuration' | 'report' | 'package') => void
  onExportCsv?: (rows: UnifiedResultItem[]) => void
  onEditMappings: () => void
  onCopyPreview: (text: string) => void
}

export function ConversionResults({
  activePairId,
  activeMeta,
  prepared,
  result,
  downloadingId,
  copiedOutput,
  resultTab,
  convertedSections,
  activeSection,
  filteredSectionRows,
  excludedItems,
  excludedCategories,
  filteredExcludedItems,
  resultSearch,
  resultCategory,
  onSwitchResultTab,
  onSelectSectionCategory,
  onResultSearchChange,
  onResultCategoryChange,
  onExport,
  onExportCsv,
  onEditMappings,
  onCopyPreview,
}: ConversionResultsProps) {
  const configuration = configurationExport(result)
  const [excludedFilter, setExcludedFilter] = useState<'attention' | 'reference' | 'all'>('attention')
  const shownExcluded = useMemo(() => filteredExcludedItems.filter(item => excludedFilter === 'all' || (excludedFilter === 'reference' ? reviewClassification(item) === 'Reference only' : reviewClassification(item) !== 'Reference only')), [filteredExcludedItems, excludedFilter])
  const referenceCount = result.excludedItems.filter(item => reviewClassification(item) === 'Reference only').length
  const [findQuery, setFindQuery] = useState('')
  const [findStatus, setFindStatus] = useState('')
  const previewRef = useRef<HTMLTextAreaElement>(null)
  function findNext() {
    const viewer = previewRef.current
    if (!viewer || !findQuery) return
    const text = viewer.value
    const query = findQuery
    const offset = viewer.selectionEnd
    let index = text.indexOf(query, offset)
    if (index < 0) index = text.indexOf(query)
    if (index < 0) { setFindStatus('No match'); return }
    viewer.focus()
    viewer.setSelectionRange(index, index + query.length)
    setFindStatus('Match at character ' + (index + 1).toLocaleString())
  }
  const convertedColumns = useMemo<DataTableColumn<ResultTableRow>[]>(() => {
    if (!activeSection) return []
    const shortKeys = new Set(['type', 'action', 'log', 'metric', 'vr', 'protocol', 'ports'])
    const identityKeys = new Set(['source', 'target', 'rule'])
    return activeSection.columns.map((col) => ({
      key: col.key,
      label: col.label,
      mono: col.mono,
      widthKind: col.badge || shortKeys.has(col.key)
        ? 'short'
        : identityKeys.has(col.key)
          ? 'identity'
          : 'content',
      cellText: (row) => row.cells[col.key] ?? '—',
      renderCell: col.badge === 'action'
        ? (_row, _idx, text) => <StatusText tone={actionBadgeVariant(text) === 'info' ? 'neutral' : actionBadgeVariant(text) as 'allow' | 'deny'}>{text}</StatusText>
        : col.badge === 'status'
          ? (_row, _idx, text) => <StatusText tone={migrationStatusTone(text)}>{text}</StatusText>
          : undefined,
    }))
  }, [activeSection])

  const excludedColumns = useMemo<DataTableColumn<UnifiedResultItem>[]>(() => [
    {
      key: 'category',
      label: 'Category',
      widthKind: 'short',
      cellText: (item) => item.category,
    },
    {
      key: 'sourceName',
      label: 'Source Name',
      widthKind: 'identity',
      mono: true,
      cellText: (item) => item.sourceName,
    },
    {
      key: 'disposition',
      label: 'Status',
      widthKind: 'short',
      cellText: reviewClassification,
      renderCell: (item, _idx, text) => <StatusText tone={migrationStatusTone(text, item.disposition)}>{text}</StatusText>,
    },
    {
      key: 'detail',
      label: 'Reason',
      widthKind: 'content',
      cellText: (item) => [item.detail, item.attributes?.dependencies && Array.isArray(item.attributes.dependencies) ? 'Dependencies: ' + item.attributes.dependencies.join(', ') : ''].filter(Boolean).join('; ') || '—',
    },
  ], [])

  return (
    <div className={styles.card + ' ' + styles.resultWorkspace}>
      <div className={styles.cardHeader}>
        <div>
          <div className={styles.resultTitleRow}>
            <h4 className={styles.cardTitle}>{activeMeta.targetLabel}</h4>
            <StatusText tone={result.status === 'PARTIAL' ? 'warn' : result.status === 'READY' ? 'neutral' : 'muted'}>
              {result.status === 'READY' ? 'Offline candidate' : result.status === 'PARTIAL' ? 'Partial candidate' : 'No changes'}
            </StatusText>
          </div>
          <p className={styles.muted}>{activeMeta.baseline} · {activeMeta.format} · {result.statusLabel}</p>
        </div>
        <div className={styles.headerActions}>
          {prepared && <Button type="button" variant="secondary" size="compact" onClick={onEditMappings}>Edit settings</Button>}
          <ToolbarDisclosure label={downloadingId ? 'Exporting…' : 'Export'} align="end">
            <div className={styles.exportMenu}>
              <Button type="button" variant="secondary" size="compact" disabled={downloadingId !== null || !configuration} onClick={() => onExport('configuration')}>Configuration{configuration ? ' (' + configuration.filename.slice(configuration.filename.lastIndexOf('.')) + ')' : ''}</Button>
              <Button type="button" variant="secondary" size="compact" disabled={downloadingId !== null} onClick={() => onExport('report')}>Migration Report (.xlsx)</Button>
              <Button type="button" variant="secondary" size="compact" disabled={downloadingId !== null || !configuration} onClick={() => onExport('package')}>Migration Package (.zip)</Button>
              {!configuration && <p className={styles.muted}>No generated configuration. Export the report to review remaining tasks.</p>}
            </div>
          </ToolbarDisclosure>
        </div>
      </div>
      <div className={styles.headerActions}>
        <p className={styles.muted}>Offline export only. Validate on the target before applying.</p>
        <ToolbarDisclosure label="Export details">
          {result.selectedCategories && <p className={styles.muted}>Selected: {result.selectedCategories.join(', ')}. Required dependencies may also be included.</p>}
          <p className={styles.muted}>{result.statusLabel}</p>
          {activeMeta.activationSteps?.length ? <><strong>Manual activation checklist</strong><ol>{activeMeta.activationSteps.map(step => <li key={step}>{step}</li>)}</ol></> : null}
        </ToolbarDisclosure>
      </div>
      <TabBar ariaLabel="Conversion result details" activeId={resultTab} onChange={id => onSwitchResultTab(id as ResultTab)} tabs={[
        { id: 'config', label: 'Generated config' },
        { id: 'converted', label: 'Included items', count: result.convertedItems.length },
        { id: 'excluded', label: 'Review records', count: result.excludedItems.length },
      ]} />
      {resultTab === 'converted' && (
        convertedSections.length === 0 || !activeSection ? (
          <div className={styles.emptyState}>
            <p className={styles.muted}>No converted items in this export.</p>
          </div>
        ) : (
          <>
            <div className={styles.sectionSubTabs} role="group" aria-label="Converted firewall sections">
              {convertedSections.map((section) => {
                const active = section.category === activeSection.category
                return (
                  <button
                    key={section.category}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    className={`${styles.subTabBtn} ${active ? styles.subTabBtnActive : ''}`}
                    onClick={() => {
                      onSelectSectionCategory(section.category)
                      onResultSearchChange('')
                    }}
                  >
                    <span>{section.category}</span>
                    <span className={styles.subTabCount}>{section.count}</span>
                  </button>
                )
              })}
            </div>

            <div className={styles.resultToolbar}>
              <input
                type="search"
                className={styles.resultSearchInput}
                aria-label={`Filter ${activeSection.category}`}
                placeholder={`Filter ${activeSection.category.toLowerCase()}…`}
                value={resultSearch}
                onChange={(e) => onResultSearchChange(e.target.value)}
              />
              <span className={styles.resultCount}>
                {filteredSectionRows.length === activeSection.rows.length
                  ? `${activeSection.rows.length} items`
                  : `${filteredSectionRows.length} of ${activeSection.rows.length} items`}
              </span>
            </div>

            {filteredSectionRows.length === 0 ? (
              <div className={styles.emptyState}>
                <p className={styles.muted}>No items match the current search filter.</p>
                {resultSearch && (
                  <Button
                    type="button"
                    variant="secondary"
                    size="compact"
                    onClick={() => onResultSearchChange('')}
                  >
                    Clear filter
                  </Button>
                )}
              </div>
            ) : (
              <DataTable
                layout="fill"
                rows={filteredSectionRows}
                columns={convertedColumns}
                rowKey={(row) => row.id}
                resizable
                resetKey={`${activePairId}:${activeSection.category}:${resultSearch}`}
                ariaLabel={activeSection.category}
                wrapClassName={styles.resultTable}
              />
            )}
          </>
        )
      )}

      {resultTab === 'excluded' && (
        <>
          {result.excludedReasons.length > 0 && (
            <ToolbarDisclosure label="Exclusion reasons">
            <div className={styles.excludedSummary}>
              {result.excludedReasons.map((item) => (
                <div key={item.label} className={styles.excludedChip}>
                  <strong>{item.label} ({item.count}):</strong> <span>{item.reason}</span>
                </div>
              ))}
            </div>
            </ToolbarDisclosure>
          )}

          <div className={styles.resultToolbar}>
            <select className={styles.categorySelect} aria-label="Review status" value={excludedFilter} onChange={e => setExcludedFilter(e.target.value as typeof excludedFilter)}>
              <option value="attention">Action required</option><option value="reference">Reference only</option><option value="all">All records</option>
            </select>
            <input
              type="search"
              className={styles.resultSearchInput}
              aria-label="Filter excluded items"
              placeholder="Filter by name or reason…"
              value={resultSearch}
              onChange={(e) => onResultSearchChange(e.target.value)}
            />
            <select
              className={styles.categorySelect}
              aria-label="Filter excluded by category"
              value={resultCategory}
              onChange={(e) => onResultCategoryChange(e.target.value)}
            >
              <option value="">All categories ({excludedItems.length})</option>
              {excludedCategories.map((cat) => (
                <option key={cat} value={cat}>{cat}</option>
              ))}
            </select>
            <Button type="button" variant="secondary" size="compact" aria-label="Download final review CSV"
              disabled={!onExportCsv || downloadingId !== null || !shownExcluded.length}
              title="Download all matching review records" onClick={() => onExportCsv?.(shownExcluded)}>CSV</Button>
            <span className={styles.resultCount}>
              {shownExcluded.length === excludedItems.length
                ? `${excludedItems.length} items`
                : `${shownExcluded.length} of ${excludedItems.length} items`}
            </span>
          </div>

          {shownExcluded.length === 0 ? (
            <div className={styles.emptyState}>
              <p className={styles.muted}>
                {excludedItems.length === 0
                  ? 'No review records.'
                  : 'No items match the current review filters.'}
              </p>
              {(resultSearch || resultCategory || excludedFilter !== 'all') && (
                <Button
                  type="button"
                  variant="secondary"
                  size="compact"
                  onClick={() => {
                    onResultSearchChange('')
                    onResultCategoryChange('')
                    setExcludedFilter('all')
                  }}
                >
                  Clear filters
                </Button>
              )}
            </div>
          ) : (
            <DataTable
                layout="fill"
              rows={shownExcluded}
              columns={excludedColumns}
              rowKey={(item, idx) => `${item.family}-${item.sourceName}-${idx}`}
              resizable
              resetKey={`${activePairId}:excluded:${excludedFilter}:${resultCategory}:${resultSearch}`}
              ariaLabel="Manual or excluded items"
              wrapClassName={styles.resultTable}
            />
          )}
        </>
      )}

      {resultTab === 'config' && (
        <div className={styles.previewWrap}>
          <div className={styles.previewToolbar}>
            <input type="search" className={styles.resultSearchInput} aria-label="Find in generated config" placeholder="Find in config (case sensitive)…" value={findQuery} onChange={e => {setFindQuery(e.target.value); setFindStatus('')}} onKeyDown={e => {if (e.key === 'Enter') {e.preventDefault(); findNext()}}} />
            <Button type="button" variant="secondary" size="compact" disabled={!findQuery || !result.commandPreview} onClick={findNext}>Find next</Button>
            <span className={styles.muted} role="status">{findStatus}</span>
            <Button
              type="button"
              variant="secondary"
              size="compact"
              disabled={!result.commandPreview}
              onClick={() => onCopyPreview(result.commandPreview)}
            >
              {copiedOutput ? 'Copied' : 'Copy output'}
            </Button>
          </div>
          <textarea
            ref={previewRef}
            className={styles.previewBox}
            data-workspace-viewport="fill"
            readOnly
            rows={14}
            aria-label="Generated conversion output"
            value={result.commandPreview || 'No generated output.'}
          />
        </div>
      )}
      <footer className={styles.resultFooter}>{result.convertedTotal.toLocaleString()} included · {Math.max(0, result.excludedCount - referenceCount).toLocaleString()} action required · {referenceCount.toLocaleString()} reference only · {result.commandCount.toLocaleString()} commands / files</footer>
    </div>
  )
}
