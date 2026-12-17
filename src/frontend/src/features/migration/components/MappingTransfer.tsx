import { useEffect, useRef, useState } from 'react'
import { Button } from '../../../components/common/Button'
import { saveBlobWithFallback } from '../../../platform/desktop/files'
import type { UnifiedMatchField } from '../adapters/contracts'
import { buildMappingDocument, importMappingDocument } from '../migrationMappingDocument'
import styles from '../UnifiedMigrationWorkflow.module.css'

export function MappingTransfer({ pairId, fields, values, onImport }: { pairId: string; fields: UnifiedMatchField[]; values: Record<string, string>; onImport: (values: Record<string, string>) => void }) {
  const input = useRef<HTMLInputElement>(null)
  const alive = useRef(true)
  useEffect(() => { alive.current = true; return () => { alive.current = false } }, [])
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  async function read(file: File) {
    setBusy(true)
    try {
      if (file.size > 1024 * 1024) throw new Error('Mapping file exceeds 1 MiB')
      const imported = importMappingDocument(await file.text(), pairId, fields)
      if (!alive.current) return
      if (Object.keys(imported.values).length) onImport(imported.values)
      setMessage(`${Object.keys(imported.values).length} proposals imported; ${imported.ignored} ignored. Validate mappings before approval.`)
    } catch (cause) { if (alive.current) setMessage(cause instanceof Error ? cause.message : 'Could not import mappings') }
    finally { if (alive.current) setBusy(false) }
  }
  async function save() {
    setBusy(true)
    try {
      await saveBlobWithFallback(new Blob([buildMappingDocument(pairId, fields, values)], { type: 'application/json' }), `migration_${pairId}_mapping.json`)
    } catch (cause) { if (alive.current) setMessage(cause instanceof Error ? cause.message : 'Could not export mappings') }
    finally { if (alive.current) setBusy(false) }
  }
  return <div className={styles.card}>
    <div className={styles.headerActions}>
      <span className={styles.muted}>Reusable interface / zone proposals</span>
      <input ref={input} type="file" accept=".json" hidden disabled={busy} onChange={(e) => { const file = e.currentTarget.files?.[0]; e.currentTarget.value = ''; if (file) void read(file) }} />
      <Button type="button" size="compact" variant="secondary" disabled={busy} onClick={() => input.current?.click()}>Import mappings</Button>
      <Button type="button" size="compact" variant="secondary" disabled={busy} onClick={() => void save()}>Export mappings</Button>
    </div>
    {message && <p role="status" className={styles.muted}>{message}</p>}
  </div>
}
