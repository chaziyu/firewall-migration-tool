import { useState } from 'react'
import { Button } from '../../../components/common/Button'
import { FormGrid } from '../../../components/common/FormGrid'
import { StatusText } from '../../../components/common/StatusText'
import type { ConversionMappingField } from '../types'
import styles from '../ConversionWorkspace.module.css'

interface Props {
  mappings: ConversionMappingField[]
  busy: boolean
  onApply: (changed: Record<string, unknown>) => Promise<boolean>
}

const present = (value: unknown) => value !== null && value !== undefined && value !== ''
const unresolved = (field: ConversionMappingField) => field.required && field.status === 'pending'

function writeMapping(patch: Record<string, unknown>, path: string[], value: unknown) {
  let node = patch
  for (const key of path.slice(0, -1)) {
    if (!Object.hasOwn(node, key)) node[key] = Object.create(null)
    node = node[key] as Record<string, unknown>
  }
  node[path[path.length - 1]] = value
}

export function MappingEditor({ mappings, busy, onApply }: Props) {
  const [draft, setDraft] = useState<Record<string, unknown>>({})
  const [showAll, setShowAll] = useState(false)
  const pending = mappings.filter(unresolved)
  const visible = showAll ? mappings : mappings.filter(field => unresolved(field) || field.status === 'blocked' || Object.hasOwn(draft, field.key))
  const fields = pending.length ? visible : mappings
  const valueFor = (field: ConversionMappingField) => Object.hasOwn(draft, field.key)
    ? draft[field.key] : present(field.value) ? field.value : field.suggested_value
  const changed = mappings.filter(field => field.status !== 'blocked' &&
    (Object.hasOwn(draft, field.key) || (unresolved(field) && present(valueFor(field)))))
  const setValue = (key: string, value: unknown) => setDraft(previous => ({ ...previous, [key]: value }))
  async function apply() {
    const patch: Record<string, unknown> = Object.create(null)
    for (const field of changed) {
      const value = valueFor(field)
      writeMapping(patch, field.mapping_path?.length ? field.mapping_path : [field.key], present(value) ? value : null)
    }
    if (await onApply(patch)) setDraft({})
  }
  if (!mappings.length) return <p className={styles.muted}>No mappings are required for this scope.</p>
  return <>
    <div className={styles.toolbar}>
      <StatusText tone={pending.length ? 'warn' : 'muted'}>{pending.length ? `${pending.length} mappings need review` : 'All mappings resolved'}</StatusText>
      {pending.length > 0 && <Button size="compact" variant="text" onClick={() => setShowAll(value => !value)}>{showAll ? 'Required only' : 'Show all'}</Button>}
    </div>
    {fields.some(field => unresolved(field) && present(field.suggested_value)) && <p className={styles.muted}>Verify suggested target values before applying.</p>}
    <FormGrid>
      {fields.map(field => {
        const value = valueFor(field)
        const disabled = busy || field.status === 'blocked'
        const choiceIndex = field.choices.findIndex(choice => Object.is(choice, value))
        return <label key={field.key}>
          <span>{field.label} {unresolved(field) && <StatusText tone="warn">{present(field.suggested_value) ? 'Suggested' : 'Required'}</StatusText>}</span>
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
          ) : (
            <input aria-label={field.label} type="text" value={String(value ?? '')} disabled={disabled}
              onChange={event => setValue(field.key, event.target.value)}/>
          )}
          {field.reason && field.status !== 'confirmed' && field.status !== 'auto' && <small className={styles.muted}>{field.reason}</small>}
        </label>
      })}
    </FormGrid>
    <div className={styles.toolbar}>
      {mappings.some(field => present(field.suggested_value)) && <Button type="button" size="compact" variant="secondary" disabled={busy}
        onClick={() => setDraft(Object.fromEntries(mappings.filter(field => present(field.suggested_value) && field.status !== 'blocked').map(field => [field.key, field.suggested_value])))}>
        Reset suggestions
      </Button>}
      <Button type="button" size="compact" disabled={busy || !changed.length} onClick={() => void apply()}>Apply mappings</Button>
    </div>
  </>
}
