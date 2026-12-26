import { Button } from '../../../components/common/Button'
import type { ConversionPair, ConversionScope } from '../types'
import styles from '../ConversionWorkspace.module.css'

const SCOPE_LABELS: Record<ConversionScope, string> = {
  full: 'Full configuration',
  objects: 'Objects only',
  addresses: 'Addresses only',
  services: 'Services only',
}

interface Props {
  pairs: ConversionPair[]
  selectedPair: string
  scope: ConversionScope
  busy: boolean
  onSelectPair: (pairId: string) => void
  onSelectScope: (scope: ConversionScope) => void
  onConvert: () => void
}

export function PairScopeSelector({
  pairs,
  selectedPair,
  scope,
  busy,
  onSelectPair,
  onSelectScope,
  onConvert,
}: Props) {
  const active = pairs.find((p) => p.pair_id === selectedPair)
  const scopes = active?.supported_scopes ?? ['full', 'objects', 'addresses', 'services']

  return (
    <div className={styles.controlsBar}>
      <label className={styles.field}>
        <span className={styles.label}>Target</span>
        <select
          aria-label="Target"
          className={styles.select}
          value={selectedPair}
          disabled={busy || pairs.length === 0}
          onChange={(e) => onSelectPair(e.target.value)}
        >
          {pairs.map((pair) => (
            <option key={pair.pair_id} value={pair.pair_id}>
              {pair.display_name} ({pair.target_version})
            </option>
          ))}
        </select>
      </label>

      <label className={styles.field}>
        <span className={styles.label}>Scope</span>
        <select
          aria-label="Scope"
          className={styles.select}
          value={scope}
          disabled={busy}
          onChange={(e) => onSelectScope(e.target.value as ConversionScope)}
        >
          {scopes.map((s) => (
            <option key={s} value={s}>
              {SCOPE_LABELS[s] ?? s}
            </option>
          ))}
        </select>
      </label>

      <Button type="button" variant="primary" disabled={busy || !selectedPair} onClick={onConvert}>
        {busy ? 'Converting…' : 'Convert'}
      </Button>
    </div>
  )
}
