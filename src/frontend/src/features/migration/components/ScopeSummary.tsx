import { Badge } from '../../../components/common/Badge'
import { Button } from '../../../components/common/Button'
import type { UnifiedPreparedState } from '../unifiedMigrationAdapter'
import styles from '../UnifiedMigrationWorkflow.module.css'

interface ScopeSummaryProps {
  prepared: UnifiedPreparedState
  showBreakdown: boolean
  onToggleBreakdown: () => void
}

export function ScopeSummary({
  prepared,
  showBreakdown,
  onToggleBreakdown,
}: ScopeSummaryProps) {
  if (prepared.totalCount <= 0) return null

  return (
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
            onClick={onToggleBreakdown}
          >
            {showBreakdown ? 'Hide breakdown' : 'Show breakdown'}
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

      {showBreakdown && prepared.scopeFamilies.length > 0 && (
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
  )
}
