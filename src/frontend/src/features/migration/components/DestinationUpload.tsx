import { useEffect, useRef, useState } from 'react'
import { Button } from '../../../components/common/Button'
import { FileUpload } from '../../source/FileUpload'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import type { UnifiedPairMeta } from '../adapters/contracts'
import { destinationProfile, destinationSettings } from '../destinationProfiles'
import styles from '../UnifiedMigrationWorkflow.module.css'

export type TargetChange = (source: SourceEvidence | null, metadata?: DestinationEvidence['metadata'], values?: Record<string, string>) => void

export function DestinationUpload({ meta, target, onChange, busy }: { meta: UnifiedPairMeta; target: SourceEvidence | null; onChange: TargetChange; busy: boolean }) {
  const profile = destinationProfile(meta.id)
  const fileInput = useRef<HTMLInputElement>(null)
  const alive = useRef(true)
  useEffect(() => { alive.current = true; return () => { alive.current = false } }, [])
  const [pending, setPending] = useState<SourceEvidence | null>(null)
  const [context, setContext] = useState(profile?.context ?? '')
  const [families, setFamilies] = useState<string[]>([])
  const [manager, setManager] = useState('')
  const [domainId, setDomainId] = useState('')
  const [error, setError] = useState('')
  const [reading, setReading] = useState(false)

  async function read(file: File) {
    setError('')
    setReading(true)
    try {
      if (file.size > 32 * 1024 * 1024) throw new Error('Target configuration exceeds 32 MiB')
      const text = await file.text()
      if (!text.trim()) throw new Error('Target configuration is empty')
      if (!alive.current) return
      const source = { vendor: meta.targetVendor, source_text: text, source_name: file.name }
      if (profile) { setPending(source); setFamilies([]) }
      else onChange(source)
    } catch (cause) { if (alive.current) setError(cause instanceof Error ? cause.message : 'Could not read target configuration') }
    finally { if (alive.current) setReading(false) }
  }

  function apply() {
    if (!pending) return
    try {
      const { metadata, values } = destinationSettings(meta.id, context, families, manager, domainId)
      onChange(pending, metadata, values)
      setPending(null)
      setError('')
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Invalid destination evidence') }
  }

  return <div className={styles.card}>
    {!target && !pending && <div className={styles.targetUpload}>
      <FileUpload file={null} onChange={file => { if (file) void read(file) }} disabled={busy || reading} maxBytes={32 * 1024 * 1024}
        title={reading ? 'Reading target…' : 'Upload existing target (optional)'}
        helpText={(profile?.managed ? 'Native management JSON export' : 'Native configuration file') + ' · Maximum 32 MiB'}
        accept={profile?.managed ? '.json,.txt' : '.conf,.cfg,.txt,.xml,.set'} />
      <p className={styles.muted}>New / unverified target</p>
    </div>}
    {target && <div className={styles.headerActions}>
      <input ref={fileInput} type="file" hidden accept={profile?.managed ? '.json,.txt' : '.conf,.cfg,.txt,.xml,.set'} disabled={busy || reading}
        onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ''; if (file) void read(file) }} />
      <span className={styles.muted}>{target?.source_name ? `Existing target: ${target.source_name}` : 'New / unverified target'}</span>
      <Button type="button" size="compact" variant="secondary" disabled={busy || reading} onClick={() => fileInput.current?.click()}>{reading ? 'Reading…' : target ? 'Replace target' : 'Upload existing target'}</Button>
      {target && <Button type="button" size="compact" variant="secondary" disabled={busy || reading} onClick={() => { setPending(null); onChange(null) }}>Remove</Button>}
    </div>}
    {pending && profile && <div className={styles.card}>
      <h4 className={styles.cardTitle}>Destination evidence: {pending.source_name}</h4>
      <p className={styles.muted}>Declare only configuration families known to be completely collected. Unchecked families cannot establish target absence. Native parser and planner validation still apply.</p>
      {profile.managed && <p className={styles.muted}>Use a native Management/FMC JSON export, not an appliance backup archive. Do not include credentials.</p>}
      <div className={styles.globalGrid}>
        <label className={styles.globalField}>Context / domain<input className={styles.input} value={context} readOnly={!profile.contextEditable} onChange={(e) => setContext(e.target.value)} /></label>
        <label className={styles.globalField}>Version<input className={styles.input} readOnly value={profile.version} /></label>
        <label className={styles.globalField}>Mode<input className={styles.input} readOnly value={profile.mode} /></label>
        {profile.managed && <label className={styles.globalField}>Management server<input className={styles.input} value={manager} onChange={(e) => setManager(e.target.value)} /></label>}
        {profile.managed === 'fmc' && <label className={styles.globalField}>FMC domain UUID<input className={styles.input} value={domainId} onChange={(e) => setDomainId(e.target.value)} /></label>}
      </div>
      {profile.families.length > 0 && <fieldset><legend>Complete evidence families</legend><div className={styles.globalGrid}>{profile.families.map((family) => <label key={family}><input type="checkbox" checked={families.includes(family)} onChange={(e) => setFamilies((old) => e.target.checked ? [...old, family] : old.filter((f) => f !== family))} /> {family.replaceAll('_', ' ')}</label>)}</div></fieldset>}
      <div className={styles.headerActions}><Button type="button" disabled={busy} onClick={apply}>Validate target evidence</Button><Button type="button" variant="secondary" onClick={() => { setPending(null); setError('') }}>Cancel</Button></div>
    </div>}
    {error && <p role="alert">{error}</p>}
  </div>
}
