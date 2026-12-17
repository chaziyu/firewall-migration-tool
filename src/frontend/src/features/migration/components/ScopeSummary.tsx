import { Button } from '../../../components/common/Button'
import type { UnifiedPreparedState } from '../adapters/contracts'
import styles from '../UnifiedMigrationWorkflow.module.css'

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
        <div>
          <h4 className={styles.cardTitle}>Conversion summary</h4>
          <p className={styles.muted}>
            {prepared.totalCount.toLocaleString()} candidate items
          </p>
        </div>
        {!compact && prepared.scopeFamilies.length > 0 && (
          <Button
            type="button"
            variant="secondary"
            size="compact"
            onClick={onToggleBreakdown}
          >
            {showBreakdown ? 'Hide breakdown' : 'Show breakdown'}
          </Button>
        )}
      </div>

      <div className={styles.scopePills} aria-label="Conversion readiness">
        <span className={styles.readyText}>{prepared.readyCount.toLocaleString()} Ready in plan</span>
        <span className={styles.reviewText}>{prepared.blockedCount.toLocaleString()} Blocked / needs review</span>
        <span>{prepared.manualCount.toLocaleString()} Manual / unsupported</span>
      </div>
      {!compact && showBreakdown && prepared.scopeFamilies.length > 0 && (
        <div className={styles.tableScroll}>
          <table className={styles.scopeTable}>
            <thead>
              <tr>
                <th scope="col">Category</th>
                <th scope="col">Ready</th>
                <th scope="col">Blocked / needs review</th>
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
  )
}
