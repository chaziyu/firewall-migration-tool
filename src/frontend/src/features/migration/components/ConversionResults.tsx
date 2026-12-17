import { useMemo } from 'react'
import { Badge } from '../../../components/common/Badge'
import { Button } from '../../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import type { ResultSectionTable, ResultTableRow } from '../migrationResultTables'
import { actionBadgeVariant, type ResultTab } from '../presentation/workflowHelpers'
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
  onDownload: (item: UnifiedConversionResult['downloads'][number]) => void
  onDownloadHtmlReport: () => void
  onDownloadReviewPackage: () => void
  onDownloadManualTasks: () => void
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
  onDownload,
  onDownloadHtmlReport,
  onDownloadReviewPackage,
  onDownloadManualTasks,
  onEditMappings,
  onCopyPreview,
}: ConversionResultsProps) {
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
        ? (_row, _idx, text) => <Badge variant={actionBadgeVariant(text)}>{text}</Badge>
        : col.badge === 'status'
          ? (_row, _idx, text) => <Badge variant="allow">{text}</Badge>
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
      cellText: (item) => item.disposition,
      renderCell: (_item, _idx, text) => <Badge variant="warn">{text}</Badge>,
    },
    {
      key: 'detail',
      label: 'Reason',
      widthKind: 'content',
      cellText: (item) => [item.detail, item.attributes?.dependencies && Array.isArray(item.attributes.dependencies) ? 'Dependencies: ' + item.attributes.dependencies.join(', ') : ''].filter(Boolean).join('; ') || '—',
    },
  ], [])

  return (
    <div className={styles.card}>
      <div className={styles.cardHeader}>
        <div>
          <div className={styles.resultTitleRow}>
            <h4 className={styles.cardTitle}>{activeMeta.targetLabel}</h4>
            <Badge variant={result.status === 'READY' ? 'allow' : result.status === 'PARTIAL' ? 'warn' : 'info'}>
              {result.status === 'READY' ? 'Candidate' : result.status === 'PARTIAL' ? 'Partial' : 'No changes'}
            </Badge>
          </div>
          <p className={styles.muted}>
            Baseline: {activeMeta.baseline} · {activeMeta.format} · {result.statusLabel}
          </p>
          {result.selectedCategories && <p className={styles.muted}>Selected: {result.selectedCategories.join(', ')}. Required dependencies may also be included.</p>}
          <p className={styles.muted}>Offline export only. Validate on the target before applying or activating any changes.</p>
        </div>
        <div className={styles.headerActions}>
          {result.downloads.map((item) => (
            <Button
              key={item.id}
              type="button"
              size="compact"
              variant={item.primary ? 'primary' : 'secondary'}
              disabled={downloadingId !== null}
              onClick={() => onDownload(item)}
            >
              {downloadingId === item.id ? 'Downloading…' : item.label}
            </Button>
          ))}
          <Button
            type="button"
            variant="secondary"
            size="compact"
            disabled={downloadingId !== null}
            onClick={onDownloadHtmlReport}
          >
            HTML report (.html)
          </Button>
          <Button type="button" variant="secondary" size="compact" disabled={downloadingId !== null} onClick={onDownloadReviewPackage}>Review package (.zip)</Button>
          {result.excludedItems.length > 0 && <Button type="button" variant="secondary" size="compact" disabled={downloadingId !== null} onClick={onDownloadManualTasks}>Manual tasks (.csv)</Button>}
          {prepared && (
            <Button
              type="button"
              variant="secondary"
              size="compact"
              onClick={onEditMappings}
            >
              Review / edit
            </Button>
          )}
        </div>
      </div>

      <div className={styles.kpiStrip} aria-label="Conversion metrics">
        <button
          type="button"
          className={`${styles.kpiTile} ${resultTab === 'converted' ? styles.kpiTileActive : ''}`}
          onClick={() => onSwitchResultTab('converted')}
        >
          <span className={styles.kpiLabel}>Included items</span>
          <span className={styles.kpiValue}>{result.convertedTotal}</span>
          <span className={styles.muted}>{result.convertedItems.filter((item) => item.disposition === 'REUSE').length} reused</span>
        </button>
        <button
          type="button"
          className={`${styles.kpiTile} ${resultTab === 'excluded' ? styles.kpiTileActive : ''}`}
          onClick={() => onSwitchResultTab('excluded')}
        >
          <span className={styles.kpiLabel}>Excluded / Manual</span>
          <span className={styles.kpiValue}>{result.excludedCount}</span>
        </button>
        <button
          type="button"
          className={`${styles.kpiTile} ${resultTab === 'config' ? styles.kpiTileActive : ''}`}
          onClick={() => onSwitchResultTab('config')}
        >
          <span className={styles.kpiLabel}>Commands / Files</span>
          <span className={styles.kpiValue}>{result.commandCount}</span>
        </button>
      </div>

      <div className={styles.tabBar} role="tablist" aria-label="Conversion result details">
        <button
          type="button"
          role="tab"
          aria-selected={resultTab === 'converted'}
          className={`${styles.tabButton} ${resultTab === 'converted' ? styles.tabButtonActive : ''}`}
          onClick={() => onSwitchResultTab('converted')}
        >
          <span>Included Items</span>
          <span className={styles.tabCount}>{result.convertedItems.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={resultTab === 'excluded'}
          className={`${styles.tabButton} ${resultTab === 'excluded' ? styles.tabButtonActive : ''}`}
          onClick={() => onSwitchResultTab('excluded')}
        >
          <span>Manual / Excluded</span>
          <span className={styles.tabCount}>{result.excludedItems.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={resultTab === 'config'}
          className={`${styles.tabButton} ${resultTab === 'config' ? styles.tabButtonActive : ''}`}
          onClick={() => onSwitchResultTab('config')}
        >
          <span>Generated Config</span>
          <span className={styles.tabCount}>{result.commandCount}</span>
        </button>
      </div>

      {activeMeta.activationSteps?.length ? <details className={styles.muted}><summary>Manual activation checklist</summary><ol>{activeMeta.activationSteps.map((step) => <li key={step}>{step}</li>)}</ol></details> : null}

      {resultTab === 'converted' && (
        convertedSections.length === 0 || !activeSection ? (
          <div className={styles.emptyState}>
            <p className={styles.muted}>No converted items in this export.</p>
          </div>
        ) : (
          <>
            <div className={styles.sectionSubTabs} role="tablist" aria-label="Converted firewall sections">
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
                rows={filteredSectionRows}
                columns={convertedColumns}
                rowKey={(row) => row.id}
                resizable
                resetKey={`${activePairId}:${activeSection.category}:${resultSearch}`}
                ariaLabel={activeSection.category}
              />
            )}
          </>
        )
      )}

      {resultTab === 'excluded' && (
        <>
          {result.excludedReasons.length > 0 && (
            <div className={styles.excludedSummary}>
              {result.excludedReasons.map((item) => (
                <div key={item.label} className={styles.excludedChip}>
                  <strong>{item.label} ({item.count}):</strong> <span>{item.reason}</span>
                </div>
              ))}
            </div>
          )}

          <div className={styles.resultToolbar}>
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
            <span className={styles.resultCount}>
              {filteredExcludedItems.length === excludedItems.length
                ? `${excludedItems.length} items`
                : `${filteredExcludedItems.length} of ${excludedItems.length} items`}
            </span>
          </div>

          {filteredExcludedItems.length === 0 ? (
            <div className={styles.emptyState}>
              <p className={styles.muted}>
                {excludedItems.length === 0
                  ? 'No excluded or manual items.'
                  : 'No items match the current search or category filter.'}
              </p>
              {(resultSearch || resultCategory) && (
                <Button
                  type="button"
                  variant="secondary"
                  size="compact"
                  onClick={() => {
                    onResultSearchChange('')
                    onResultCategoryChange('')
                  }}
                >
                  Clear filters
                </Button>
              )}
            </div>
          ) : (
            <DataTable
              rows={filteredExcludedItems}
              columns={excludedColumns}
              rowKey={(item, idx) => `${item.family}-${item.sourceName}-${idx}`}
              resizable
              resetKey={`${activePairId}:excluded:${resultCategory}:${resultSearch}`}
              ariaLabel="Manual or excluded items"
            />
          )}
        </>
      )}

      {resultTab === 'config' && (
        <div className={styles.previewWrap}>
          <div className={styles.previewToolbar}>
            <span className={styles.muted}>
              Generated target output ({result.commandCount} commands/files)
            </span>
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
            className={styles.previewBox}
            readOnly
            rows={14}
            aria-label="Generated conversion output"
            value={result.commandPreview || 'No generated output.'}
          />
        </div>
      )}
    </div>
  )
}
