import { useState } from 'react'
import { Badge } from '../../../components/common/Badge'
import { Button } from '../../../components/common/Button'
import type { ConversionMappingField } from '../types'
import styles from '../ConversionWorkspace.module.css'

interface Props {
  mappings: ConversionMappingField[]
  busy: boolean
  onApply: (changed: Record<string, unknown>) => void
}

export function MappingEditor({ mappings, busy, onApply }: Props) {
  const [draft, setDraft] = useState<Record<string, string>>({})

  if (mappings.length === 0) {
    return <p className={styles.muted}>No mapping inputs are required for this scope.</p>
  }

  const dirtyCount = Object.keys(draft).length

  const handleSubmit = () => {
    if (dirtyCount === 0) return
    onApply(draft)
    setDraft({})
  }

  return (
    <div className={styles.sectionStack}>
      <div className={styles.sectionActions}>
        <span className={styles.muted}>
          {mappings.filter((m) => m.required && m.status === 'pending').length} required mapping(s) pending
        </span>
        <Button type="button" variant="primary" disabled={busy || dirtyCount === 0} onClick={handleSubmit}>
          Apply changes ({dirtyCount})
        </Button>
      </div>

      <div className={styles.mappingList}>
        {mappings.map((field) => {
          const currentValue = field.key in draft ? draft[field.key] : String(field.value ?? '')
          return (
            <div key={field.key} className={styles.mappingRow}>
              <div className={styles.mappingMeta}>
                <strong>{field.label}</strong>
                <div className={styles.mappingTags}>
                  <Badge>{field.family}</Badge>
                  <Badge>{field.status}</Badge>
                </div>
                {field.reason && <span className={styles.muted}>{field.reason}</span>}
              </div>
              <div className={styles.mappingInput}>
                {field.choices.length > 0 ? (
                  <select
                    className={styles.select}
                    value={currentValue}
                    disabled={busy}
                    onChange={(e) => setDraft((prev) => ({ ...prev, [field.key]: e.target.value }))}
                  >
                    <option value="">Select…</option>
                    {field.choices.map((c) => {
                      const str = String(c)
                      return (
                        <option key={str} value={str}>
                          {str}
                        </option>
                      )
                    })}
                  </select>
                ) : (
                  <input
                    className={styles.input}
                    type="text"
                    value={currentValue}
                    placeholder={field.suggested_value ? String(field.suggested_value) : 'Enter target value'}
                    disabled={busy}
                    onChange={(e) => setDraft((prev) => ({ ...prev, [field.key]: e.target.value }))}
                  />
                )}
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
