import { DestinationUpload, type TargetChange } from './DestinationUpload'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { Badge } from '../../../components/common/Badge'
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
  selectedCategories?: string[]
  targetSource: SourceEvidence | null
  onTargetSource: TargetChange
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
  selectedCategories,
  targetSource,
  onTargetSource,
}: PairSelectionProps) {
  const missingRequired = missingCount > 0
  const busy = phase === 'preparing' || phase === 'converting'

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

      {activeMeta.targetUploadAvailable && <DestinationUpload meta={activeMeta} target={targetSource} busy={busy} onChange={onTargetSource} />}
      {activeMeta.destinationComparison && (
        <details className={styles.muted}>
          <summary>Compatibility &amp; target comparison</summary>
          <p>{activeMeta.destinationComparison}</p>
          <p>{activeMeta.executionMode}</p>
          {!activeMeta.targetUploadAvailable && <p>Existing-target upload is not yet exposed for this pair in this workspace.</p>}
        </details>
      )}
      {phase === 'matching' && prepared && (
        <div className={styles.headerActions}>
          <Badge variant={missingRequired || !reviewCurrent ? 'warn' : 'info'}>
            {missingRequired ? `Missing ${missingCount}` : reviewCurrent ? 'Plan prepared' : 'Review changed mappings'}
          </Badge>
          <Button
            type="button"
            disabled={reviewCurrent && (missingRequired || selectedCategories?.length === 0)}
            onClick={onConvertClick}
          >
            {reviewCurrent ? selectedCategories === undefined ? 'Approve & generate export' : 'Approve selective export' : 'Validate mappings'}
          </Button>
        </div>
      )}
    </div>
  )
}
