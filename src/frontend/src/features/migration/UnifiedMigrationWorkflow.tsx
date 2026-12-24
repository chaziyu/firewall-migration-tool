import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Badge } from '../../components/common/Badge'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { SourcePreviewData } from '../source/types'
import { saveBlobWithFallback } from '../../utils/desktop'
import { buildMigrationHtmlReport, downloadHtmlReport } from './migrationHtmlReport'
import { buildConvertedSectionTables } from './migrationResultTables'
import {
  executeUnifiedConversion,
  groupUnifiedFields,
  prepareUnifiedMigration,
  UNIFIED_PAIR_CATALOG,
  type UnifiedConversionResult,
  type UnifiedMappingRow,
  type UnifiedMatchField,
  type UnifiedPreparedState,
  type UnifiedResultItem,
} from './unifiedMigrationAdapter'
import styles from './UnifiedMigrationWorkflow.module.css'

type Props = {
  preview: SourcePreviewData
  sourceEvidence: SourceEvidence
  sourceKey: string
  onSidebarSlotChange?: (slot: { content: ReactNode; widthPx?: number | null } | null) => void
  onSwitchToReadConfig?: () => void
}

type RowFilter = 'all' | 'missing' | 'edited'
type ResultTab = 'converted' | 'excluded' | 'config'

const INITIAL_RESULT_ROW_LIMIT = 250

function isFieldEdited(
  field: UnifiedMatchField,
  matchValues: Record<string, string>,
  initialAutoValues: Record<string, string>,
): boolean {
  const current = (matchValues[field.key] ?? '').trim()
  const initial = (initialAutoValues[field.key] ?? '').trim()
  return current !== initial
}

function rowFields(row: UnifiedMappingRow): UnifiedMatchField[] {
  return Object.values(row.fields).filter((field): field is UnifiedMatchField => Boolean(field))
}

function actionBadgeVariant(value: string): 'allow' | 'deny' | 'info' {
  const lower = value.trim().toLowerCase()
  if (lower === 'allow' || lower === 'permit' || lower === 'accept') return 'allow'
  if (lower === 'deny' || lower === 'drop' || lower === 'reject' || lower === 'block') return 'deny'
  return 'info'
}

function filterResultItems(items: UnifiedResultItem[], query: string, category: string): UnifiedResultItem[] {
  const q = query.trim().toLowerCase()
  return items.filter((item) => {
    if (category && item.category !== category) return false
    if (!q) return true
    return (
      item.sourceName.toLowerCase().includes(q)
      || item.targetName.toLowerCase().includes(q)
      || item.category.toLowerCase().includes(q)
      || item.detail.toLowerCase().includes(q)
      || (item.scope?.toLowerCase().includes(q) ?? false)
    )
  })
}

/** Unified, linear 3-step conversion workflow across all 9 supported migration pairs. */
export function UnifiedMigrationWorkflow({
  preview,
  sourceEvidence,
  sourceKey,
  onSidebarSlotChange,
  onSwitchToReadConfig,
}: Props) {
  const availablePairs = useMemo(
    () => UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === preview.vendor),
    [preview.vendor],
  )
  const [selectedPairId, setSelectedPairId] = useState<string>(() => availablePairs[0]?.id ?? '')
  const activePairId = availablePairs.some((item) => item.id === selectedPairId)
    ? selectedPairId
    : (availablePairs[0]?.id ?? '')
  const activeMeta = availablePairs.find((item) => item.id === activePairId) ?? null

  const [matchValues, setMatchValues] = useState<Record<string, string>>({})
  const [initialAutoValues, setInitialAutoValues] = useState<Record<string, string>>({})
  const [prepared, setPrepared] = useState<UnifiedPreparedState | null>(null)
  const [result, setResult] = useState<UnifiedConversionResult | null>(null)
  const [phase, setPhase] = useState<'idle' | 'preparing' | 'matching' | 'converting' | 'done'>('idle')
  const [error, setError] = useState<string | null>(null)
  const [downloadingId, setDownloadingId] = useState<string | null>(null)
  const [searchQuery, setSearchQuery] = useState('')
  const [rowFilter, setRowFilter] = useState<RowFilter>('all')
  const [showScopeBreakdown, setShowScopeBreakdown] = useState(false)
  const [resultTab, setResultTab] = useState<ResultTab>('converted')
  const [selectedSectionCategory, setSelectedSectionCategory] = useState('')
  const [resultSearch, setResultSearch] = useState('')
  const [resultCategory, setResultCategory] = useState('')
  const [showAllResultRows, setShowAllResultRows] = useState(false)
  const [copiedOutput, setCopiedOutput] = useState(false)

  const requestSeq = useRef(0)

  const handleSelectPair = useCallback((pairId: string) => {
    if (pairId === activePairId) return
    setSelectedPairId(pairId)
    setMatchValues({})
    setInitialAutoValues({})
    setPrepared(null)
    setResult(null)
    setSearchQuery('')
    setRowFilter('all')
    setShowScopeBreakdown(false)
  }, [activePairId])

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
                  onClick={() => handleSelectPair(pair.id)}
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
  }, [onSidebarSlotChange, availablePairs, activePairId, handleSelectPair, onSwitchToReadConfig])

  useEffect(() => {
    if (!onSidebarSlotChange) return
    return () => onSidebarSlotChange(null)
  }, [onSidebarSlotChange])

  const runPrepareAndMaybeConvert = useCallback(async (
    pairId: string,
    values: Record<string, string>,
    forceConvert = false,
  ) => {
    const seq = ++requestSeq.current
    setError(null)
    setResult(null)
    setCopiedOutput(false)
    setResultTab('converted')
    setSelectedSectionCategory('')
    setResultSearch('')
    setResultCategory('')
    setShowAllResultRows(false)
    setPhase('preparing')
    try {
      const nextPrepared = await prepareUnifiedMigration(pairId, sourceEvidence, values)
      if (seq !== requestSeq.current) return
      setPrepared(nextPrepared)

      const mergedValues: Record<string, string> = { ...values }
      const baselineValues: Record<string, string> = {}
      for (const field of nextPrepared.fields) {
        if (!mergedValues[field.key]?.trim() && field.value.trim()) {
          mergedValues[field.key] = field.value
        }
        baselineValues[field.key] = field.value.trim()
      }
      setMatchValues(mergedValues)
      if (!forceConvert) {
        setInitialAutoValues(baselineValues)
      }

      if (nextPrepared.fields.length === 0 || forceConvert) {
        if (nextPrepared.fields.some((field) => !mergedValues[field.key]?.trim())) {
          setPhase('matching')
          return
        }
        setPhase('converting')
        const converted = await executeUnifiedConversion(pairId, sourceEvidence, nextPrepared, mergedValues)
        if (seq !== requestSeq.current) return
        setResult(converted)
        setPhase('done')
      } else {
        setPhase('matching')
      }
    } catch (cause) {
      if (seq !== requestSeq.current) return
      setError(cause instanceof Error ? cause.message : 'Conversion preparation failed')
      setPhase(prepared ? 'matching' : 'idle')
    }
  }, [sourceEvidence, prepared])

  useEffect(() => {
    if (!activePairId) return
    let active = true
    queueMicrotask(() => {
      if (active) void runPrepareAndMaybeConvert(activePairId, {})
    })
    return () => { active = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activePairId, sourceKey])

  const grouped = useMemo(
    () => groupUnifiedFields(prepared?.fields ?? []),
    [prepared?.fields],
  )

  const missingCount = useMemo(
    () => (prepared?.fields ?? []).filter((field) => !(matchValues[field.key] ?? '').trim()).length,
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

  const visibleSectionRows = showAllResultRows
    ? filteredSectionRows
    : filteredSectionRows.slice(0, INITIAL_RESULT_ROW_LIMIT)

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

  const visibleExcludedItems = showAllResultRows
    ? filteredExcludedItems
    : filteredExcludedItems.slice(0, INITIAL_RESULT_ROW_LIMIT)

  if (!availablePairs.length || !activeMeta) {
    return (
      <section className={styles.card} aria-label="Migration">
        <h3 className={styles.cardTitle}>Migration</h3>
        <p className={styles.muted}>
          Automated target conversion is currently available for FortiGate and Palo Alto PAN-OS source configurations.
        </p>
      </section>
    )
  }

  async function handleConvertClick() {
    if (!activePairId) return
    await runPrepareAndMaybeConvert(activePairId, matchValues, true)
  }

  async function handleDownload(item: UnifiedConversionResult['downloads'][number]) {
    setDownloadingId(item.id)
    setError(null)
    try {
      const blob = await item.download()
      await saveBlobWithFallback(blob, item.filename)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Download failed')
    } finally {
      setDownloadingId(null)
    }
  }

  function handleDownloadHtmlReport() {
    if (!result || !activeMeta) return
    const html = buildMigrationHtmlReport({
      sourceVendor: preview.vendor ?? activeMeta.sourceVendor,
      targetLabel: activeMeta.targetLabel,
      baseline: activeMeta.baseline,
      format: activeMeta.format,
      result,
      mappingColumns: grouped.mappingColumns,
      mappingRows: grouped.mappingRows,
      globalFields: grouped.globalFields,
      matchValues,
    })
    downloadHtmlReport(html, `migration_${activeMeta.id}_report.html`)
  }

  function handleResetDefaults() {
    setMatchValues({ ...initialAutoValues })
    setRowFilter('all')
    setSearchQuery('')
  }

  async function handleCopyPreview(text: string) {
    try {
      await navigator.clipboard?.writeText(text)
      setCopiedOutput(true)
      window.setTimeout(() => setCopiedOutput(false), 2000)
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  }

  function switchResultTab(nextTab: ResultTab) {
    setResultTab(nextTab)
    setResultSearch('')
    setResultCategory('')
    setShowAllResultRows(false)
  }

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
          onChange={(e) => setMatchValues((prev) => ({ ...prev, [field.key]: e.target.value }))}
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
        onChange={(e) => setMatchValues((prev) => ({ ...prev, [field.key]: e.target.value }))}
      />
    )
  }

  const missingRequired = missingCount > 0

  return (
    <section className={styles.container} aria-label="Convert configuration">
      <div className={styles.targetBar}>
        <div className={styles.targetMeta}>
          <h3 className={styles.cardTitle}>
            {onSidebarSlotChange ? `Target: ${activeMeta.targetLabel}` : 'Target Platform'}
          </h3>
          <p className={styles.muted}>
            Baseline: {activeMeta.baseline} · Output: {activeMeta.format}
          </p>
        </div>

        {!onSidebarSlotChange && (
          <div className={styles.targetGrid} role="radiogroup" aria-label="Target platform">
            {availablePairs.map((pair) => {
              const active = pair.id === activePairId
              return (
                <button
                  key={pair.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  className={`${styles.targetChip} ${active ? styles.targetChipActive : ''}`}
                  onClick={() => handleSelectPair(pair.id)}
                >
                  <span>{pair.targetLabel}</span>
                </button>
              )
            })}
          </div>
        )}

        {phase === 'matching' && prepared && (
          <div className={styles.headerActions}>
            <Badge variant={missingRequired ? 'warn' : 'allow'}>
              {missingRequired ? `Missing ${missingCount}` : 'Ready · Auto-filled'}
            </Badge>
            <Button
              type="button"
              disabled={missingRequired}
              onClick={() => void handleConvertClick()}
            >
              Convert to {activeMeta.targetLabel}
            </Button>
          </div>
        )}
      </div>

      {error && <ErrorBanner message={error} />}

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
          {prepared.totalCount > 0 && (
            <div className={styles.scopeCard}>
              <div className={styles.cardHeader}>
                <div>
                  <h4 className={styles.cardTitle}>Conversion Scope Preview</h4>
                  <p className={styles.muted}>
                    Estimated conversion readiness before running ({prepared.totalCount} total items).
                  </p>
                </div>
                {prepared.scopeFamilies.length > 0 && (
                  <Button
                    type="button"
                    variant="secondary"
                    size="compact"
                    onClick={() => setShowScopeBreakdown((v) => !v)}
                  >
                    {showScopeBreakdown ? 'Hide breakdown' : 'Show breakdown'}
                  </Button>
                )}
              </div>

              <div className={styles.scopePills}>
                <Badge variant="allow">Ready: {prepared.readyCount}</Badge>
                <Badge variant={prepared.blockedCount > 0 ? 'info' : 'muted'}>
                  Needs mapping: {prepared.blockedCount}
                </Badge>
                <Badge variant={prepared.manualCount > 0 ? 'warn' : 'muted'}>
                  Manual / Unsupported: {prepared.manualCount}
                </Badge>
              </div>

              {prepared.scopeFamilies.length > 0 && (
                <div className={styles.scopeChips} aria-label="Scope by category">
                  {prepared.scopeFamilies.map((fam) => (
                    <span key={fam.family} className={styles.scopeChip}>
                      <span>{fam.label}:</span>
                      <strong>{fam.ready + fam.needsMapping}</strong>
                      {fam.needsMapping > 0 && <span className={styles.scopeMarker}>*</span>}
                    </span>
                  ))}
                </div>
              )}

              {showScopeBreakdown && prepared.scopeFamilies.length > 0 && (
                <div className={styles.tableScroll}>
                  <table className={styles.scopeTable}>
                    <thead>
                      <tr>
                        <th scope="col">Category</th>
                        <th scope="col">Ready</th>
                        <th scope="col">Needs Mapping</th>
                        <th scope="col">Manual / Unsupported</th>
                        <th scope="col">Total</th>
                      </tr>
                    </thead>
                    <tbody>
                      {prepared.scopeFamilies.map((fam) => (
                        <tr key={fam.family}>
                          <td>{fam.label}</td>
                          <td className={styles.monoCell}>{fam.ready}</td>
                          <td className={styles.monoCell}>{fam.needsMapping}</td>
                          <td className={styles.monoCell}>{fam.manual}</td>
                          <td className={styles.monoCell}>{fam.total}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {grouped.globalFields.length > 0 && (
            <div className={styles.card}>
              <div className={styles.cardHeader}>
                <div>
                  <h4 className={styles.cardTitle}>1. Target Environment</h4>
                  <p className={styles.muted}>
                    Global target context and baseline settings applied to the converted configuration.
                  </p>
                </div>
                <Badge variant="info">{grouped.globalFields.length} settings</Badge>
              </div>
              <div className={styles.globalGrid}>
                {grouped.globalFields.map((field) => (
                  <label key={field.key} className={styles.globalField}>
                    <span className={styles.fieldLabel}>{field.label}</span>
                    {field.scope && <span className={styles.fieldScope}>Scope: {field.scope}</span>}
                    {renderFieldControl(field)}
                  </label>
                ))}
              </div>
            </div>
          )}

          {grouped.mappingRows.length > 0 && (
            <div className={styles.card}>
              <div className={styles.cardHeader}>
                <div>
                  <h4 className={styles.cardTitle}>
                    {grouped.globalFields.length > 0 ? '2. ' : ''}Interface &amp; Zone Mappings ({grouped.mappingRows.length})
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
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
                <div className={styles.filterGroup} role="group" aria-label="Mapping filter">
                  <button
                    type="button"
                    className={`${styles.filterPill} ${rowFilter === 'all' ? styles.filterPillActive : ''}`}
                    onClick={() => setRowFilter('all')}
                  >
                    All ({rowCounts.total})
                  </button>
                  <button
                    type="button"
                    className={`${styles.filterPill} ${rowFilter === 'missing' ? styles.filterPillActive : ''}`}
                    onClick={() => setRowFilter('missing')}
                  >
                    Missing ({rowCounts.missing})
                  </button>
                  <button
                    type="button"
                    className={`${styles.filterPill} ${rowFilter === 'edited' ? styles.filterPillActive : ''}`}
                    onClick={() => setRowFilter('edited')}
                  >
                    Edited ({rowCounts.edited})
                  </button>
                </div>
                <Button
                  type="button"
                  variant="secondary"
                  size="compact"
                  disabled={editedCount === 0}
                  onClick={handleResetDefaults}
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
                    onClick={() => {
                      setSearchQuery('')
                      setRowFilter('all')
                    }}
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
                        {grouped.mappingColumns.map((col) => (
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
                            {grouped.mappingColumns.map((col) => {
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
                  onClick={() => void handleConvertClick()}
                >
                  Convert to {activeMeta.targetLabel}
                </Button>
              </div>
            </div>
          )}

          {grouped.globalFields.length === 0 && grouped.mappingRows.length === 0 && (
            <div className={styles.card}>
              <div className={styles.footerRow}>
                <span className={styles.muted}>All required target mappings were resolved automatically.</span>
                <Button type="button" onClick={() => void handleConvertClick()}>
                  Convert to {activeMeta.targetLabel}
                </Button>
              </div>
            </div>
          )}
        </>
      )}

      {phase === 'done' && result && (
        <div className={styles.card}>
          <div className={styles.cardHeader}>
            <div>
              <h4 className={styles.cardTitle}>
                {activeMeta.targetLabel} — {result.statusLabel}
              </h4>
              <p className={styles.muted}>
                Baseline: {activeMeta.baseline} · Format: {activeMeta.format}
              </p>
            </div>
            <div className={styles.headerActions}>
              <Badge variant={result.status === 'READY' ? 'allow' : result.status === 'PARTIAL' ? 'warn' : 'info'}>
                {result.status === 'READY' ? 'Ready' : result.status === 'PARTIAL' ? 'Partial' : 'No changes'}
              </Badge>
              {(prepared?.fields.length ?? 0) > 0 && (
                <Button
                  type="button"
                  variant="secondary"
                  size="compact"
                  onClick={() => setPhase('matching')}
                >
                  Edit mappings
                </Button>
              )}
            </div>
          </div>

          <div className={styles.kpiStrip} aria-label="Conversion metrics">
            <div className={styles.kpiTile}>
              <span className={styles.kpiLabel}>Converted</span>
              <span className={styles.kpiValue}>{result.convertedTotal}</span>
            </div>
            <div className={styles.kpiTile}>
              <span className={styles.kpiLabel}>Excluded / Manual</span>
              <span className={styles.kpiValue}>{result.excludedCount}</span>
            </div>
            <div className={styles.kpiTile}>
              <span className={styles.kpiLabel}>Commands / Files</span>
              <span className={styles.kpiValue}>{result.commandCount}</span>
            </div>
          </div>

          <div className={styles.actions}>
            {result.downloads.map((item) => (
              <Button
                key={item.id}
                type="button"
                variant={item.primary ? 'primary' : 'secondary'}
                disabled={downloadingId !== null}
                onClick={() => void handleDownload(item)}
              >
                {downloadingId === item.id ? 'Downloading…' : item.label}
              </Button>
            ))}
            <Button
              type="button"
              variant="secondary"
              disabled={downloadingId !== null}
              onClick={handleDownloadHtmlReport}
            >
              Download HTML report (.html)
            </Button>
          </div>

          {result.convertedFamilies.length > 0 && (
            <div className={styles.summaryGrid} aria-label="Converted summary">
              {result.convertedFamilies.map((item) => (
                <div key={item.family} className={styles.summaryTile}>
                  <span>{item.label}</span>
                  <span className={styles.summaryCount}>{item.count}</span>
                </div>
              ))}
            </div>
          )}

          <div className={styles.tabBar} role="tablist" aria-label="Conversion result details">
            <button
              type="button"
              role="tab"
              aria-selected={resultTab === 'converted'}
              className={`${styles.tabButton} ${resultTab === 'converted' ? styles.tabButtonActive : ''}`}
              onClick={() => switchResultTab('converted')}
            >
              Converted Items ({result.convertedItems.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={resultTab === 'excluded'}
              className={`${styles.tabButton} ${resultTab === 'excluded' ? styles.tabButtonActive : ''}`}
              onClick={() => switchResultTab('excluded')}
            >
              Manual / Excluded ({result.excludedItems.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={resultTab === 'config'}
              className={`${styles.tabButton} ${resultTab === 'config' ? styles.tabButtonActive : ''}`}
              onClick={() => switchResultTab('config')}
            >
              Generated Config ({result.commandCount})
            </button>
          </div>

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
                          setSelectedSectionCategory(section.category)
                          setResultSearch('')
                          setShowAllResultRows(false)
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
                    className={styles.searchInput}
                    aria-label={`Filter ${activeSection.category}`}
                    placeholder={`Filter ${activeSection.category.toLowerCase()}…`}
                    value={resultSearch}
                    onChange={(e) => {
                      setResultSearch(e.target.value)
                      setShowAllResultRows(false)
                    }}
                  />
                </div>

                {filteredSectionRows.length === 0 ? (
                  <div className={styles.emptyState}>
                    <p className={styles.muted}>No items match the current search filter.</p>
                    {resultSearch && (
                      <Button
                        type="button"
                        variant="secondary"
                        size="compact"
                        onClick={() => setResultSearch('')}
                      >
                        Clear filter
                      </Button>
                    )}
                  </div>
                ) : (
                  <>
                    <div className={styles.tableScroll}>
                      <table className={styles.resultTable}>
                        <thead>
                          <tr>
                            {activeSection.columns.map((col) => (
                              <th key={col.key} scope="col">{col.label}</th>
                            ))}
                          </tr>
                        </thead>
                        <tbody>
                          {visibleSectionRows.map((row) => (
                            <tr key={row.id}>
                              {activeSection.columns.map((col) => {
                                const val = row.cells[col.key] ?? '—'
                                if (col.badge === 'action') {
                                  return (
                                    <td key={col.key}>
                                      <Badge variant={actionBadgeVariant(val)}>{val}</Badge>
                                    </td>
                                  )
                                }
                                if (col.badge === 'status') {
                                  return (
                                    <td key={col.key}>
                                      <Badge variant="allow">{val}</Badge>
                                    </td>
                                  )
                                }
                                return (
                                  <td key={col.key} className={col.mono ? styles.sourceCell : undefined}>
                                    {val}
                                  </td>
                                )
                              })}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    {filteredSectionRows.length > INITIAL_RESULT_ROW_LIMIT && !showAllResultRows && (
                      <div className={styles.footerRow}>
                        <span className={styles.muted}>
                          Showing first {INITIAL_RESULT_ROW_LIMIT} of {filteredSectionRows.length} items in {activeSection.category}.
                        </span>
                        <Button
                          type="button"
                          variant="secondary"
                          size="compact"
                          onClick={() => setShowAllResultRows(true)}
                        >
                          Show all {filteredSectionRows.length} items
                        </Button>
                      </div>
                    )}
                  </>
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
                  className={styles.searchInput}
                  aria-label="Filter excluded items"
                  placeholder="Filter by name or reason…"
                  value={resultSearch}
                  onChange={(e) => {
                    setResultSearch(e.target.value)
                    setShowAllResultRows(false)
                  }}
                />
                <select
                  className={styles.categorySelect}
                  aria-label="Filter excluded by category"
                  value={resultCategory}
                  onChange={(e) => {
                    setResultCategory(e.target.value)
                    setShowAllResultRows(false)
                  }}
                >
                  <option value="">All categories ({excludedItems.length})</option>
                  {excludedCategories.map((cat) => (
                    <option key={cat} value={cat}>{cat}</option>
                  ))}
                </select>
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
                        setResultSearch('')
                        setResultCategory('')
                      }}
                    >
                      Clear filters
                    </Button>
                  )}
                </div>
              ) : (
                <>
                  <div className={styles.tableScroll}>
                    <table className={styles.resultTable}>
                      <thead>
                        <tr>
                          <th scope="col">Category</th>
                          <th scope="col">Source Name</th>
                          <th scope="col">Status</th>
                          <th scope="col">Reason</th>
                        </tr>
                      </thead>
                      <tbody>
                        {visibleExcludedItems.map((item, idx) => (
                          <tr key={`${item.family}-${item.sourceName}-${idx}`}>
                            <td>{item.category}</td>
                            <td className={styles.sourceCell}>{item.sourceName}</td>
                            <td>
                              <Badge variant="warn">{item.disposition}</Badge>
                            </td>
                            <td>{item.detail}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>

                  {filteredExcludedItems.length > INITIAL_RESULT_ROW_LIMIT && !showAllResultRows && (
                    <div className={styles.footerRow}>
                      <span className={styles.muted}>
                        Showing first {INITIAL_RESULT_ROW_LIMIT} of {filteredExcludedItems.length} matching items.
                      </span>
                      <Button
                        type="button"
                        variant="secondary"
                        size="compact"
                        onClick={() => setShowAllResultRows(true)}
                      >
                        Show all {filteredExcludedItems.length} items
                      </Button>
                    </div>
                  )}
                </>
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
                  onClick={() => void handleCopyPreview(result.commandPreview)}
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
      )}
    </section>
  )
}
