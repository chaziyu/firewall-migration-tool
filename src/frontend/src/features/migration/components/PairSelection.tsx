import { StatusText } from '../../../components/common/StatusText'
import { Button } from '../../../components/common/Button'
import type { UnifiedPairMeta, UnifiedPreparedState } from '../adapters/contracts'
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
  reviewCurrent: boolean
  resultCurrent?: boolean
  selectedCategories?: string[]
  sourceLabel: string
  showAction?: boolean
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
  reviewCurrent,
  resultCurrent = false,
  selectedCategories,
  sourceLabel,
  showAction = true,
}: PairSelectionProps) {
  const missingRequired = missingCount > 0

  return (
    <div className={styles.targetBar}>
      <div className={styles.targetMeta}>
        <h3 className={styles.cardTitle}>
          {sourceLabel} → {activeMeta.targetLabel}
        </h3>
        <p className={styles.muted}>
          {activeMeta.baseline} · {activeMeta.format}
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

      {showAction && phase === 'matching' && prepared && (
        <div className={styles.headerActions}>
          <StatusText tone={missingRequired || !reviewCurrent ? 'warn' : 'neutral'}>
            {missingRequired ? `${missingCount} missing fields` : resultCurrent && reviewCurrent ? 'Generated configuration is current' : reviewCurrent ? 'Ready for review' : 'Mappings changed'}
          </StatusText>
          <Button
            type="button"
            disabled={reviewCurrent && (missingRequired || selectedCategories?.length === 0)}
            onClick={onConvertClick}
          >
            {reviewCurrent ? resultCurrent ? 'View results' : selectedCategories === undefined ? 'Generate config' : 'Generate selected config' : 'Revalidate mappings'}
          </Button>
        </div>
      )}
    </div>
  )
}
