import { Button } from '../../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import type { UnifiedScopeFamily } from '../adapters/contracts'
import type { UnifiedPreparedState } from '../adapters/contracts'
import styles from '../UnifiedMigrationWorkflow.module.css'

const categoryColumns: DataTableColumn<UnifiedScopeFamily>[] = [
  { key: 'label', label: 'Category', widthKind: 'identity' },
  { key: 'ready', label: 'Ready', widthPx: 100 },
  { key: 'needsMapping', label: 'Needs review', widthPx: 125 },
  { key: 'manual', label: 'Manual / unsupported', widthPx: 165 },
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
  if (prepared.totalCount <= 0) return null

  return (
    <div className={styles.scopeCard}>
      <div className={styles.cardHeader}>
        <div className={styles.scopePills} aria-label="Conversion summary">
          <span>{prepared.totalCount.toLocaleString()} total</span>
          <span className={styles.readyText}>{prepared.readyCount.toLocaleString()} Ready in plan</span>
          <span className={styles.reviewText}>{prepared.blockedCount.toLocaleString()} Blocked / needs review</span>
          <span>{prepared.manualCount.toLocaleString()} Manual / unsupported</span>
        </div>
        {!compact && prepared.scopeFamilies.length > 0 && <Button type="button" variant="secondary" size="compact" onClick={onToggleBreakdown}>{showBreakdown ? 'Hide category totals' : 'Category totals'}</Button>}
      </div>
      {!compact && showBreakdown && prepared.scopeFamilies.length > 0 && (
        <DataTable rows={prepared.scopeFamilies} columns={categoryColumns} rowKey={row => row.family} ariaLabel="Conversion category totals" resizable />
      )}
    </div>
  )
}
