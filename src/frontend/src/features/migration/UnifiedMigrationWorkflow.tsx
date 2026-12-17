import { type ReactNode, useEffect, useState } from 'react'
import { Button } from '../../components/common/Button'
import { TabBar } from '../../components/templates/TabBar'
import { MappingTransfer } from './components/MappingTransfer'
import { buildMappingDocument } from './migrationMappingDocument'
import { reviewClassification } from './adapters/normalization'
import { buildManualTasksCsv, buildReviewPackage } from './migrationReviewExports'
import { MigrationPlanReview } from './components/MigrationPlanReview'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { DestinationUpload } from './components/DestinationUpload'
import { VENDOR_DISPLAY_NAMES } from '../report/types'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { SourcePreviewData } from '../source/types'
import { buildMigrationHtmlReport, downloadHtmlReport } from './migrationHtmlReport'
import { ConversionResults } from './components/ConversionResults'
import { MappingEditor } from './components/MappingEditor'
import { PairSelection } from './components/PairSelection'
import { ScopeSummary } from './components/ScopeSummary'
import { useMigrationMappings } from './hooks/useMigrationMappings'
import { useMigrationResults } from './hooks/useMigrationResults'
import { useMigrationWorkflow } from './hooks/useMigrationWorkflow'
import { useToolChatSnapshot } from '../chat/workspaceChatContext'
import styles from './UnifiedMigrationWorkflow.module.css'

type Props = {
  preview: SourcePreviewData
  sourceEvidence: SourceEvidence
  sourceKey: string
  onSidebarSlotChange?: (slot: { content: ReactNode; widthPx?: number | null } | null) => void
  onSwitchToReadConfig?: () => void
}

type ReviewView = 'summary' | 'mappings' | 'target'

/** Shared review and offline export workflow across supported migration pairs. */
export function UnifiedMigrationWorkflow({
  preview,
  sourceEvidence,
  sourceKey,
  onSidebarSlotChange,
  onSwitchToReadConfig,
}: Props) {
  const workflow = useMigrationWorkflow({
    preview,
    sourceEvidence,
    sourceKey,
    onSidebarSlotChange,
  })
  const mappings = useMigrationMappings(
    workflow.prepared,
    workflow.matchValues,
    workflow.setMatchValues,
    workflow.initialAutoValues,
  )
  const results = useMigrationResults(workflow.result)
  const [detail, setDetail] = useState<{ key: string; view: ReviewView }>({ key: '', view: 'summary' })

  const {
    availablePairs,
    activePairId,
    activeMeta,
    matchValues,
    setMatchValues,
    initialAutoValues,
    prepared,
    result,
    phase,
    setPhase,
    error,
    downloadingId,
    showScopeBreakdown,
    setShowScopeBreakdown,
    copiedOutput,
    handleSelectPair,
    handleConvertClick,
    handleDownload,
    handleCopyPreview,
    catalogLoading, catalogError, retryCatalog, reviewCurrent, targetSource, handleTargetSource, selectedCategories, setSelectedCategories,
  } = workflow

  const reviewKey = sourceKey + ':' + activePairId
  const reviewView = detail.key === reviewKey ? detail.view : 'summary'
  const showReview = (view: ReviewView) => setDetail({ key: reviewKey, view })

  useToolChatSnapshot('migration', {
    stage: error ? 'failed' : phase,
    vendor: preview.vendor ?? null,
    target_vendor: activeMeta?.targetVendor ?? null,
    ready: prepared?.readyCount ?? null,
    blocked: prepared?.blockedCount ?? null,
    manual: prepared?.manualCount ?? null,
    converted: phase === 'done' ? result?.convertedTotal ?? null : null,
    excluded: phase === 'done' ? result?.excludedCount ?? null : null,
    commands: phase === 'done' ? result?.commandCount ?? null : null,
    conversion_status: phase === 'done' ? result?.status ?? null : null,
  }, phase === 'done' ? result : prepared)

  function selectPairAndReset(pairId: string) {
    handleSelectPair(pairId)
    setDetail({ key: '', view: 'summary' })
    mappings.resetMappingFilters()
    results.resetResultState()
  }

  async function convertAndReset() {
    results.resetResultState()
    await handleConvertClick()
  }

  useEffect(() => {
    if (!onSidebarSlotChange) return
    onSidebarSlotChange({
      content: (
        <div className="fw-nav-group fw-nav-group-sections">
          <div className="fw-nav-label">Convert To</div>
          <nav
            className="fw-nav-list"
            role="radiogroup"
            aria-label="Target platform"
          >
            {availablePairs.map((pair) => {
              const active = pair.id === activePairId
              return (
                <button
                  key={pair.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  className={`fw-nav-btn${active ? ' active' : ''}`}
                  onClick={() => {
                    handleSelectPair(pair.id)
                    setDetail({ key: '', view: 'summary' })
                    mappings.resetMappingFilters()
                    results.resetResultState()
                  }}
                >
                  <span className="fw-nav-icon" aria-hidden="true">
                    <svg className="fw-nav-svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
                      <path d="M5 12h14m-4-4 4 4-4 4" />
                    </svg>
                  </span>
                  <span className="fw-nav-text">{pair.targetLabel}</span>
                  <span className="fw-nav-count">{pair.format}</span>
                </button>
              )
            })}
          </nav>
          {onSwitchToReadConfig && (
            <div className={styles.sidebarOtherGroup} role="group" aria-label="Workspace navigation">
              <div className={styles.sidebarOtherLabel}>OTHER</div>
              <button
                type="button"
                className="fw-nav-btn"
                onClick={onSwitchToReadConfig}
              >
                <span className="fw-nav-icon" aria-hidden="true">
                  <svg className="fw-nav-svg" viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
                    <path d="M6 4h9l4 4v12H6zM14 4v4h4M9 12h6M9 16h4" />
                  </svg>
                </span>
                <span className="fw-nav-text">Inspect in Read Config</span>
              </button>
            </div>
          )}
        </div>
      ),
    })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [onSidebarSlotChange, availablePairs, activePairId, handleSelectPair, onSwitchToReadConfig])

  useEffect(() => {
    if (!onSidebarSlotChange) return
    return () => onSidebarSlotChange(null)
  }, [onSidebarSlotChange])

  if (catalogLoading) return <LoadingState label="Loading conversion capabilities…" />
  if (catalogError) return <section className={styles.card}><ErrorBanner message={catalogError} /><Button type="button" onClick={retryCatalog}>Retry</Button></section>

  if (!availablePairs.length || !activeMeta) {
    return (
      <section className={styles.card} aria-label="Migration">
        <h3 className={styles.cardTitle}>Migration</h3>
        <p className={styles.muted}>
          No offline conversion target is registered for this source. Configuration inspection remains available.
        </p>
      </section>
    )
  }

  function currentHtmlReport() {
    if (!result || !activeMeta) return ''
    return buildMigrationHtmlReport({
      sourceVendor: preview.vendor ?? activeMeta.sourceVendor,
      targetLabel: activeMeta.targetLabel,
      baseline: activeMeta.baseline,
      format: activeMeta.format,
      result,
      mappingColumns: mappings.grouped.mappingColumns,
      mappingRows: mappings.grouped.mappingRows,
      globalFields: mappings.grouped.globalFields,
      matchValues,
    })
  }

  function handleDownloadHtmlReport() {
    if (result && activeMeta) downloadHtmlReport(currentHtmlReport(), `migration_${activeMeta.id}_report.html`)
  }

  function handleDownloadReviewPackage() {
    if (!result || !activeMeta || !prepared) return
    const steps = activeMeta.activationSteps ?? []
    const manifest = { format: 'fwmigrate-review-package', version: 1, pair_id: activePairId, baseline: activeMeta.baseline,
      status: result.status, selected_categories: result.selectedCategories ?? null, target_snapshot_supplied: Boolean(targetSource),
      included_items: result.convertedTotal, excluded_items: result.excludedCount, native_exports: result.downloads.map((item) => item.filename), deployment_available: false }
    void handleDownload({ id: 'review-package', label: 'Review package', filename: `migration_${activePairId}_review.zip`, download: async () => buildReviewPackage({
      'README.txt': ['OFFLINE REVIEW PACKAGE — NOT A DEVICE CONFIGURATION', 'Download the separate native vendor bundle from Convert Config. Preserve its original files and ordering.', result.statusLabel, 'Device validation and activation remain manual.', ...steps.map((step, index) => `${index + 1}. ${step}`)].join('\n') + '\n',
      'manifest.json': JSON.stringify(manifest, null, 2), 'mapping.json': buildMappingDocument(activePairId, prepared.fields, matchValues),
      'manual_tasks.csv': buildManualTasksCsv(result.excludedItems.filter(item => reviewClassification(item) !== 'Reference only')),
      'reference_inventory.csv': buildManualTasksCsv(result.excludedItems.filter(item => reviewClassification(item) === 'Reference only')),
      'migration_report.html': currentHtmlReport(),
    }) })
  }

  const sourceLabel = VENDOR_DISPLAY_NAMES[preview.vendor ?? ''] || activeMeta.sourceVendor
  const busy = phase === 'preparing' || phase === 'converting'

  return (
    <section className={styles.container + ' fw-convert-workspace' + (phase === 'done' && result ? ' fw-convert-result' : phase === 'matching' && prepared ? ' fw-convert-detail' : '')} aria-label="Convert configuration">
        {(!onSidebarSlotChange || phase !== 'done') && (
          <PairSelection
            key={sourceKey + ':' + activePairId}
            availablePairs={availablePairs}
            activePairId={activePairId}
            activeMeta={activeMeta}
            hasSidebarSlot={Boolean(onSidebarSlotChange)}
            phase={phase}
            prepared={prepared}
            missingCount={mappings.missingCount}
            onSelectPair={selectPairAndReset}
            onConvertClick={() => void convertAndReset()}
            reviewCurrent={reviewCurrent}
            selectedCategories={selectedCategories}
            sourceLabel={sourceLabel}
            showAction
          />
        )}

        {error && <ErrorBanner message={error} />}
        {error && !prepared && phase === 'matching' && <Button type="button" onClick={() => void convertAndReset()}>Retry preparation</Button>}

        {(phase === 'preparing' || phase === 'converting') && (
          <div className={styles.card}>
            <LoadingState
              label={
                phase === 'preparing'
                  ? `Analyzing ${activeMeta.targetLabel} mappings…`
                  : `Converting configuration to ${activeMeta.targetLabel}…`
              }
            />
          </div>
        )}

        {phase === 'matching' && prepared && (
          <>
            <TabBar ariaLabel="Conversion review sections" activeId={reviewView}
              onChange={id => showReview(id as ReviewView)} tabs={[
                { id: 'summary', label: 'Review', domId: 'convert-tab-summary', ariaControls: 'convert-review-panel' },
                { id: 'mappings', label: 'Mappings', domId: 'convert-tab-mappings', ariaControls: 'convert-review-panel', badge: mappings.rowCounts.missing ? String(mappings.rowCounts.missing) + ' missing' : undefined },
                { id: 'target', label: 'Target & settings', domId: 'convert-tab-target', ariaControls: 'convert-review-panel' },
              ]} />
            {!reviewCurrent && <p className={styles.reviewText} role="status">Inputs changed. Revalidate before generating; counts reflect the previous plan.</p>}
            {selectedCategories?.length === 0 && <p className={styles.reviewText} role="status">Select at least one category in Target &amp; settings.</p>}
            <div id="convert-review-panel" role="tabpanel" aria-labelledby={'convert-tab-' + reviewView} className={styles.reviewPanel}>
              {reviewView === 'summary' && <>
                <ScopeSummary prepared={prepared} showBreakdown={showScopeBreakdown} onToggleBreakdown={() => setShowScopeBreakdown(v => !v)} />
                <p className={styles.muted}>Offline candidate only. Review exclusions and validate policies, NAT, routing and VPN on the target before applying.</p>
                <MigrationPlanReview key={reviewKey + ':items'} section="items" items={prepared.reviewItems ?? []} reviewCurrent={reviewCurrent} selectiveAvailable={Boolean(activeMeta.selectiveAvailable)} selectedCategories={selectedCategories} onSelectCategories={setSelectedCategories} />
              </>}
              {reviewView === 'target' && <div className={styles.card}>
                <h4 className={styles.cardTitle}>Existing target configuration</h4>
                {activeMeta.targetUploadAvailable ? <DestinationUpload meta={activeMeta} target={targetSource} busy={busy} onChange={handleTargetSource} /> : <p className={styles.muted}>Existing-target upload is not available for this conversion pair.</p>}
                {activeMeta.destinationComparison && <p className={styles.muted}>{activeMeta.destinationComparison}</p>}
                <details className={styles.targetNotes}>
                  <summary>Validation limits</summary>
                  {activeMeta.executionMode && <p className={styles.muted}>{activeMeta.executionMode}</p>}
                  <p className={styles.muted}>A supplied snapshot does not verify live hardware, traffic or deployment compatibility.</p>
                </details>
              </div>}
              {reviewView === 'mappings' && prepared.fields.some(field => field.groupKind === 'mapping') && <MappingTransfer key={reviewKey} pairId={activePairId} fields={prepared.fields} values={matchValues} onImport={values => setMatchValues(old => ({ ...old, ...values }))} />}
            {(reviewView === 'mappings' || reviewView === 'target') && <MappingEditor
              section={reviewView === 'mappings' ? 'mappings' : 'settings'}
              prepared={prepared}
              globalFields={mappings.grouped.globalFields}
              mappingColumns={mappings.grouped.mappingColumns}
              mappingRows={mappings.grouped.mappingRows}
              filteredRows={mappings.filteredRows}
              hasScopeColumn={mappings.hasScopeColumn}
              matchValues={matchValues}
              initialAutoValues={initialAutoValues}
              missingCount={mappings.missingCount}
              editedCount={mappings.editedCount}
              rowCounts={mappings.rowCounts}
              searchQuery={mappings.searchQuery}
              rowFilter={mappings.rowFilter}
              onSearchChange={mappings.setSearchQuery}
              onRowFilterChange={mappings.setRowFilter}
              onFieldChange={(key, value) => setMatchValues((prev) => ({ ...prev, [key]: value }))}
              onResetDefaults={mappings.handleResetDefaults}
              onClearFilters={mappings.resetMappingFilters}
            />}
              {reviewView === 'target' && <MigrationPlanReview key={reviewKey + ':scope'} section="scope" items={prepared.reviewItems ?? []} reviewCurrent={reviewCurrent} selectiveAvailable={Boolean(activeMeta.selectiveAvailable)} selectedCategories={selectedCategories} onSelectCategories={setSelectedCategories} />}
            </div>
          </>
        )}

        {phase === 'done' && result && (
          <ConversionResults
            activePairId={activePairId}
            activeMeta={activeMeta}
            prepared={prepared}
            result={result}
            downloadingId={downloadingId}
            copiedOutput={copiedOutput}
            resultTab={results.resultTab}
            convertedSections={results.convertedSections}
            activeSection={results.activeSection}
            filteredSectionRows={results.filteredSectionRows}
            excludedItems={results.excludedItems}
            excludedCategories={results.excludedCategories}
            filteredExcludedItems={results.filteredExcludedItems}
            resultSearch={results.resultSearch}
            resultCategory={results.resultCategory}
            onSwitchResultTab={results.switchResultTab}
            onSelectSectionCategory={results.setSelectedSectionCategory}
            onResultSearchChange={results.setResultSearch}
            onResultCategoryChange={results.setResultCategory}
            onDownload={(item) => void handleDownload(item)}
            onDownloadHtmlReport={handleDownloadHtmlReport}
            onDownloadReviewPackage={handleDownloadReviewPackage}
            onDownloadManualTasks={() => void handleDownload({ id: 'manual-tasks', label: 'Review records', filename: `migration_${activePairId}_review_records.csv`, download: async () => new Blob([buildManualTasksCsv(result.excludedItems)], { type: 'text/csv;charset=utf-8' }) })}
            onEditMappings={() => { showReview('summary'); setPhase('matching') }}
            onCopyPreview={(text) => void handleCopyPreview(text)}
          />
        )}
    </section>
  )
}
