import type { ConversionPair } from '../types'

function targetLabel(pair: ConversionPair) {
  return pair.target_vendor === 'palo_alto' ? 'PAN-OS' : pair.target_vendor === 'fortigate' ? 'FortiGate' : pair.target_vendor
}

export function TargetSelector({ pairs, selected, onSelect }: {
  pairs: ConversionPair[]; selected: string; onSelect: (pair: string) => void
}) {
  if (pairs.length === 1) return <strong>{targetLabel(pairs[0])}</strong>
  if (!pairs.length) return null
  return <select aria-label="Target" className="ui-compact-select" value={selected}
    onChange={event => onSelect(event.target.value)}>
    <option value="" disabled>Select target</option>
    {pairs.map(pair => <option key={pair.pair_id} value={pair.pair_id}>{targetLabel(pair)}</option>)}
  </select>
}
