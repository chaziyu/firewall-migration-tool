import { useMemo, useState } from 'react'
import { useRelationshipEvidence } from './useRelationshipEvidence'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchPolicyRelationships } from '../../source/sourceApi'
import type { ReportRow } from '../reportFormatting'
import { networkText, sdwanKindLabel, sdwanModel, sdwanNodes } from './networkModel'
import { RelationshipViewer } from './RelationshipViewer'
import styles from './NetworkDiagram.module.css'

export function SdwanDiagram({ entry, source, navigate }: {
  entry: ReportRow; source?: SourceEvidence | null; navigate?: (id: string, section: string) => void
}) {
  const nodes = useMemo(() => sdwanNodes(entry), [entry])
  const [focus, setFocus] = useState('')
  const [query, setQuery] = useState('')
  const id = networkText(entry.object_id)
  const { data, error, loading, retry } = useRelationshipEvidence(true, 'fortigate', source, 'sdwan', id, fetchPolicyRelationships)
  const matching = nodes.filter(n => (n.label + ' ' + n.detail + ' ' + sdwanKindLabel[n.kind]).toLowerCase().includes(query.trim().toLowerCase()))
  const selected = matching.find(n => n.id === focus) ?? matching[0]
  function openRelated(id: string, section: string) {
    if (section === 'sdwan-local') { setQuery(''); setFocus(id) }
    else navigate?.(id, section)
  }
  return <section className={styles.explorer} aria-label="SD-WAN configuration relationships">
    <div className={styles.controls}>
      <label>Find SD-WAN item<input value={query} onChange={e => setQuery(e.target.value)} placeholder="Zone, member, rule or health check" /></label>
      <label>Focus<select value={selected?.id ?? ''} onChange={e => setFocus(e.target.value)} disabled={!matching.length}>
        {!matching.length && <option value="">No matching records</option>}
        {matching.map(n => <option key={n.id} value={n.id}>{sdwanKindLabel[n.kind]} · {n.label}</option>)}
      </select></label>
    </div>
    {!id || !source ? <p className={styles.note}>Cross-section policy and route evidence unavailable.</p>
      : loading ? <p role="status">Loading policy and route references…</p>
      : error ? <div role="alert"><p>Policy and route evidence: {error}</p><button type="button" className="secondary-button button-compact" onClick={retry}>Retry</button></div>
      : <p className={styles.note}>Explicit policy and static route zone references included.</p>}
    {selected ? <RelationshipViewer key={selected.id} model={sdwanModel(entry, nodes, selected, data?.edges ?? [])} navigate={openRelated} /> : <p role="status">No matching SD-WAN items.</p>}
  </section>
}
