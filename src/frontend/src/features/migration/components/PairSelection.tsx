import { Badge } from '../../../components/common/Badge'
import { Button } from '../../../components/common/Button'
import type { UnifiedPairMeta, UnifiedPreparedState } from '../unifiedMigrationAdapter'
import styles from '../UnifiedMigrationWorkflow.module.css'

interface PairSelectionProps {
  availablePairs: UnifiedPairMeta[]
  activePairId: string
  activeMeta: UnifiedPairMeta
  hasSidebarSlot: boolean
  phase: 'idle' | 'preparing' | 'matching' | 'converting' | 'done'
  prepared: UnifiedPreparedState | null
  missingCount: number
  onSelectPair: (pairId: string) => void
  onConvertClick: () => void
}

export function PairSelection({
  availablePairs,
  activePairId,
  activeMeta,
  hasSidebarSlot,
  phase,
  prepared,
  missingCount,
  onSelectPair,
  onConvertClick,
}: PairSelectionProps) {
  const missingRequired = missingCount > 0

  return (
    <div className={styles.targetBar}>
      <div className={styles.targetMeta}>
        <h3 className={styles.cardTitle}>
          {hasSidebarSlot ? `Target: ${activeMeta.targetLabel}` : 'Target Platform'}
        </h3>
        <p className={styles.muted}>
          Baseline: {activeMeta.baseline} · Output: {activeMeta.format}
        </p>
      </div>

      {!hasSidebarSlot && (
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
                onClick={() => onSelectPair(pair.id)}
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
            onClick={onConvertClick}
          >
            Convert to {activeMeta.targetLabel}
          </Button>
        </div>
      )}
    </div>
  )
}
