import { useEffect, useRef, useState } from 'react'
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
  targetSource: SourceEvidence | null
  onTargetSource: (source: SourceEvidence | null) => void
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
  targetSource,
  onTargetSource,
}: PairSelectionProps) {
  const missingRequired = missingCount > 0
  const fileInput = useRef<HTMLInputElement>(null)
  const [fileError, setFileError] = useState('')
  const [reading, setReading] = useState(false)
  const alive = useRef(true)
  useEffect(() => { alive.current = true; return () => { alive.current = false } }, [])
  const busy = phase === 'preparing' || phase === 'converting'

  async function loadTarget(file: File) {
    setFileError('')
    setReading(true)
    try {
      if (file.size > 32 * 1024 * 1024) throw new Error('Target configuration exceeds 32 MiB')
      const text = await file.text()
      if (!text.trim()) throw new Error('Target configuration is empty')
      if (alive.current) onTargetSource({ vendor: activeMeta.targetVendor, source_text: text, source_name: file.name })
    } catch (cause) { if (alive.current) setFileError(cause instanceof Error ? cause.message : 'Could not read target configuration') }
    finally { if (alive.current) setReading(false) }
  }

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

      {activeMeta.targetUploadAvailable && (
        <div className={styles.headerActions}>
          <input ref={fileInput} type="file" hidden accept=".conf,.cfg,.txt,.xml" disabled={busy || reading}
            onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ''; if (file) void loadTarget(file) }} />
          <span className={styles.muted}>{targetSource?.source_name ? `Existing target: ${targetSource.source_name}` : 'New / unverified target'}</span>
          <Button type="button" size="compact" variant="secondary" disabled={busy || reading} onClick={() => fileInput.current?.click()}>
            {reading ? 'Reading…' : targetSource ? 'Replace target' : 'Upload existing target'}
          </Button>
          {targetSource && <Button type="button" size="compact" variant="secondary" disabled={busy || reading} onClick={() => onTargetSource(null)}>Remove</Button>}
          {fileError && <span role="alert">{fileError}</span>}
        </div>
      )}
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
            disabled={(reviewCurrent && missingRequired) || reading}
            onClick={onConvertClick}
          >
            {reviewCurrent ? 'Approve & generate export' : 'Validate mappings'}
          </Button>
        </div>
      )}
    </div>
  )
}
