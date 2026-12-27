import { Button } from '../../../components/common/Button'
import { StatusText } from '../../../components/common/StatusText'
import type { ConversionMappingField } from '../types'
import { mappingPatch } from '../presentation'
import styles from '../ConversionWorkspace.module.css'

interface Props {
  mappings: ConversionMappingField[]
  busy: boolean
  onApply: (changed: Record<string, unknown>) => Promise<boolean>
  draft: Record<string, unknown>
  onDraftChange: (draft: Record<string, unknown>) => void
}

const unresolved = (field: ConversionMappingField) => field.required && field.status !== 'resolved'

export function MappingEditor({ mappings, busy, onApply, draft, onDraftChange: setDraft }: Props) {
  const valueFor = (field: ConversionMappingField) => Object.hasOwn(draft, field.key)
    ? draft[field.key] : field.value
  const changed = mappings.filter(field => Object.hasOwn(draft, field.key))
  const setValue = (key: string, value: unknown) => setDraft({ ...draft, [key]: value })
  async function apply() {
    if (await onApply(mappingPatch(changed, valueFor))) {
      const remaining = { ...draft }
      for (const field of changed) delete remaining[field.key]
      setDraft(remaining)
    }
  }
  if (!mappings.length) return null
  return <div className={styles.inlineMappings}>
      {mappings.map(field => {
        const value = valueFor(field)
        const disabled = busy
        const choiceIndex = field.choices.findIndex(choice => Object.is(choice, value))
        return <label key={field.key}>
          <span>{field.label} {unresolved(field) && <StatusText tone="warn">Required</StatusText>}</span>
          {field.choices.length > 0 ? (
            <select aria-label={field.label} value={choiceIndex < 0 ? '' : String(choiceIndex)} disabled={disabled}
              onChange={event => setValue(field.key, event.target.value === '' ? null : field.choices[Number(event.target.value)])}>
              <option value="">Select…</option>
              {field.choices.map((choice, index) => <option key={index} value={index}>{String(choice)}</option>)}
            </select>
          ) : field.input_type === 'boolean' ? (
            <select aria-label={field.label} value={typeof value === 'boolean' ? String(value) : ''} disabled={disabled}
              onChange={event => setValue(field.key, event.target.value === '' ? null : event.target.value === 'true')}>
              <option value="">Select…</option><option value="true">Yes</option><option value="false">No</option>
            </select>
          ) : field.input_type === 'number' || typeof value === 'number' ? (
            <input aria-label={field.label} type="number" value={String(value ?? '')} disabled={disabled}
              onChange={event => setValue(field.key, Number.isFinite(event.target.valueAsNumber) ? event.target.valueAsNumber : null)}/>
          ) : (
            <input aria-label={field.label} type="text" value={String(value ?? '')} disabled={disabled}
              onChange={event => setValue(field.key, event.target.value)}/>
          )}
          {field.reason && <small className={styles.muted}>{field.reason}</small>}
        </label>
      })}
    <div className={styles.toolbar}>
      <Button type="button" size="compact" variant="secondary" disabled={busy || !mappings.length}
        onClick={() => setDraft({ ...draft, ...Object.fromEntries(mappings.map(field => [field.key, null])) })}>
        Reset to automatic
      </Button>
      <Button type="button" size="compact" disabled={busy || !changed.length} onClick={() => void apply()}>Apply changes</Button>
    </div>
  </div>
}
