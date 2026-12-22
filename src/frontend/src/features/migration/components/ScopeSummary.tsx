import { useMemo } from 'react'
import { reviewSummary } from '../adapters/normalization'
import { Button } from '../../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import type { UnifiedScopeFamily } from '../adapters/contracts'
import type { UnifiedPreparedState } from '../adapters/contracts'
import styles from '../UnifiedMigrationWorkflow.module.css'

const categoryColumns: DataTableColumn<UnifiedScopeFamily>[] = [
  { key: 'label', label: 'Category', widthKind: 'identity' },
  { key: 'ready', label: 'Ready', widthPx: 100 },
  { key: 'needsMapping', label: 'Needs input', widthPx: 125 },
  { key: 'manual', label: 'Manual', widthPx: 110 },
  { key: 'referenceOnly', label: 'Reference only', widthPx: 130, cellText: row => String(row.referenceOnly ?? 0) },
  { key: 'total', label: 'Total', widthPx: 100 },
]

interface ScopeSummaryProps {
  compact?: boolean
  prepared: UnifiedPreparedState
  showBreakdown: boolean
  onToggleBreakdown: () => void
}

export function ScopeSummary({
  compact = false,
  prepared,
  showBreakdown,
  onToggleBreakdown,
}: ScopeSummaryProps) {
  const families = useMemo(() => prepared.reviewItems ? reviewSummary(prepared.reviewItems) : prepared.scopeFamilies, [prepared.reviewItems, prepared.scopeFamilies])
  const counts = families.reduce((acc, row) => ({ ready: acc.ready + row.ready, needs: acc.needs + row.needsMapping, manual: acc.manual + row.manual, reference: acc.reference + (row.referenceOnly ?? 0), total: acc.total + row.total }), { ready: 0, needs: 0, manual: 0, reference: 0, total: 0 })
  if (!counts.total) return null

  return (
    <div className={styles.scopeCard}>
      <div className={styles.cardHeader}>
        <div className={styles.scopeCounts} aria-label="Conversion summary">
          <span className={styles.readyText}>{counts.ready.toLocaleString()} Ready</span>
          <span className={counts.needs ? styles.reviewText : undefined}>{counts.needs.toLocaleString()} Needs input</span>
          <span className={counts.manual ? styles.reviewText : undefined}>{counts.manual.toLocaleString()} Manual</span>
          <span className={styles.muted}>{counts.reference.toLocaleString()} Reference only</span>
        </div>
        {!compact && families.length > 0 && <Button type="button" variant="secondary" size="compact" onClick={onToggleBreakdown}>{showBreakdown ? 'Hide category totals' : 'Category totals'}</Button>}
      </div>
      {!compact && showBreakdown && families.length > 0 && (
        <DataTable rows={families} columns={categoryColumns} rowKey={row => row.family} ariaLabel="Conversion category totals" resizable />
      )}
    </div>
  )
}
