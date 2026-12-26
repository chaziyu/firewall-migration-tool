import type { ReactNode } from 'react'
import { Button } from '../../../components/common/Button'
import type { ConversionPair, ConversionScope } from '../types'
import styles from '../ConversionWorkspace.module.css'

const SCOPE_LABELS: Record<ConversionScope, string> = {
  full: 'Full',
  objects: 'Objects',
  addresses: 'Addresses',
  services: 'Services',
}

function targetLabel(pair: ConversionPair) {
  const name = pair.target_vendor === 'palo_alto' ? 'PAN-OS' : pair.target_vendor === 'fortigate' ? 'FortiGate' : pair.target_vendor
  return [name, pair.target_version].filter(Boolean).join(' ')
}

interface Props {
  pairs: ConversionPair[]
  selectedPair: string
  scope: ConversionScope
  busy: boolean
  hasResult: boolean
  onSelectPair: (pairId: string) => void
  onSelectScope: (scope: ConversionScope) => void
  onConvert: () => void
  children?: ReactNode
}

export function PairScopeSelector({ pairs, selectedPair, scope, busy, hasResult, onSelectPair, onSelectScope, onConvert, children }: Props) {
  const active = pairs.find(pair => pair.pair_id === selectedPair)
  if (!active) return null
  return (
    <div className={styles.toolbar}>
      {pairs.length === 1 ? <strong>{targetLabel(active)}</strong> : (
        <select aria-label="Target" className="ui-compact-select" value={selectedPair} disabled={busy}
          onChange={event => onSelectPair(event.target.value)}>
          {pairs.map(pair => <option key={pair.pair_id} value={pair.pair_id}>{targetLabel(pair)}</option>)}
        </select>
      )}
      <select aria-label="Scope" className="ui-compact-select" value={scope} disabled={busy}
        onChange={event => onSelectScope(event.target.value as ConversionScope)}>
        {active.supported_scopes.map(value => <option key={value} value={value}>{SCOPE_LABELS[value]}</option>)}
      </select>
      {!hasResult && <Button type="button" variant="primary" size="compact" disabled={busy} onClick={onConvert}>
        {busy ? 'Converting…' : 'Convert'}
      </Button>}
      {children && <div className={styles.actions}>{children}</div>}
    </div>
  )
}
