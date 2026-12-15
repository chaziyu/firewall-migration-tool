import { SecurityProfileDetails, SecurityProfileReferences } from './securityProfiles/SecurityProfileDetails'
import { useEffect, useRef, useState } from 'react'
import { detailGroups, fieldLabel } from './presentation/columns'
import { cellBadgeVariant, compactValue, isMonoColumn, safeValue, type ReportRow } from './reportFormatting'
import './ReportDetails.css'
import { AddressGroupExplorer } from './objects/AddressGroupExplorer'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { ObjectAnalysisDetails } from './objects/analysis/ObjectAnalysisDetails'
import { ObjectReferences } from './objects/ObjectReferences'
import { IdentityReferences } from './identity/IdentityReferences'

function ReportValue({ value, fieldKey = '' }: { value: unknown; fieldKey?: string }) {
  if (Array.isArray(value) && value.length && value.every((item) => item === null || typeof item !== 'object')) {
    const visible = value.slice(0, 5)
    const remaining = value.slice(5)
    const renderItems = (items: unknown[], offset: number) => <ul className="report-value-list">{items.map((item, index) => <li key={offset + index} className={isMonoColumn(fieldKey) ? 'fw-cell-mono' : undefined}>{compactValue(item)}</li>)}</ul>
    return <div className="report-value-collection">{renderItems(visible, 0)}{remaining.length > 0 && <details className="report-value-list-more"><summary>Show {remaining.length} more {remaining.length === 1 ? 'value' : 'values'}</summary>{renderItems(remaining, 5)}</details>}</div>
  }
  if (Array.isArray(value) && value.length && value.every((item) => item !== null && typeof item === 'object')) {
    return <div className="report-nested-records">{value.map((item, index) => {
      const record = item as Record<string, unknown>
      const name = record.object_name ?? record.name ?? record.policy_name ?? record.display_name
      const label = typeof name === 'string' && name.trim() ? name : `Entry ${index + 1}`
      if (fieldKey === 'configured_permissions') return <div className="fw-kv-row" key={index}>
        <span>{compactValue(record.area)}{record.channel ? ` · ${record.channel}` : ''}</span>
        <span>{compactValue(record.configured_access)}</span>
      </div>
      return <details key={index}><summary>{label}</summary><dl className="finding-nested">{Object.entries(record).map(([key, nested]) => <div key={key}><dt>{fieldLabel(key)}</dt><dd><ReportValue value={nested} fieldKey={key} /></dd></div>)}</dl></details>
    })}</div>
  }
  if (value !== null && typeof value === 'object' && Object.keys(value).length) {
    return <details className="report-nested fw-expander"><summary>{compactValue(value)}</summary><dl className="finding-nested">{Object.entries(value).map(([key, item]) => <div key={key}><dt>{Array.isArray(value) ? `Entry ${Number(key) + 1}` : fieldLabel(key)}</dt><dd><ReportValue value={item} fieldKey={key} /></dd></div>)}</dl></details>
  }
  const badge = fieldKey ? cellBadgeVariant(fieldKey, value) : null
  if (badge) {
    return <span className={`report-detail-value fw-badge fw-badge-${badge}`}>{compactValue(value)}</span>
  }
  const prose = typeof value === 'string' && (value.includes('\n') || /comment|description|message|notes?|remark|banner|script|command/i.test(fieldKey))
  return <span className={`report-detail-value${isMonoColumn(fieldKey) ? ' fw-cell-mono' : ''}${prose ? ' report-prose' : ''}`}>{compactValue(value)}</span>
}

export function ReportDetails({ sourceEvidence, row, subsection = '', vendor = '', finding = false, target, onNavigate, onNavigateObject, onReturn, onClose, previous, next }: {
  sourceEvidence?: SourceEvidence | null
  row: ReportRow; subsection?: string; vendor?: string; finding?: boolean
  target?: { label: string; rows: unknown[] } | null
  onNavigate?: () => void; onClose: () => void; previous?: () => void; next?: () => void
  onReturn?: () => void
  onNavigateObject?: (objectId: string, section: string) => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const closeRequested = useRef(false)
  const [mobile, setMobile] = useState(() => window.matchMedia('(max-width: 760px)').matches)
  useEffect(() => {
    const media = window.matchMedia('(max-width: 760px)')
    const update = () => setMobile(media.matches)
    media.addEventListener('change', update)
    return () => media.removeEventListener('change', update)
  }, [])
  useEffect(() => {
    const dialog = ref.current!
    const trigger = document.activeElement as HTMLElement | null
    if (mobile) dialog.showModal()
    else dialog.show()
    dialog.querySelector<HTMLButtonElement>('[data-close]')?.focus()
    return () => { dialog.close(); if (trigger?.isConnected) trigger.focus() }
  }, [mobile])
  useEffect(() => {
    closeRequested.current = false
    const content = ref.current?.querySelector<HTMLElement>('.finding-inspector-content')
    if (!content) return
    content.scrollTop = 0
    content.querySelectorAll<HTMLDetailsElement>('details[open]').forEach((details) => { details.open = false })
  }, [row])
  const scope = row.scope ?? row.vdom
  const identityKey = ['object_name', 'name', 'serial_number', 'user_id', 'policy_name', 'display_name', 'policy_id', 'route_id'].find((key) => row[key] != null && row[key] !== '')
  const identity = identityKey ? row[identityKey] : undefined
  const displayIdentity = identity == null ? 'Details' : String(identity)
  const displayTitle = `${displayIdentity}${scope == null ? '' : ` · ${String(scope)}`}`
  const title = `${finding ? 'Finding' : fieldLabel(subsection) || 'Object'}: ${displayTitle}`
  const profile = !finding && Array.isArray(row.referencing_policies)
  const groups = profile ? [] : detailGroups(row, subsection, vendor)
  const renderGroups = () => (profile ? detailGroups(row, subsection, vendor) : groups).map((group) => {
        const fields = <dl className="finding-details">{group.fields.map(([key, value]) => <div key={key} className="fw-kv-row"><dt className="fw-kv-row-label">{fieldLabel(key)}</dt><dd className="fw-kv-row-val"><ReportValue value={value} fieldKey={key} /></dd></div>)}</dl>
        if (group.title === 'Empty / not reported fields' || group.title === 'Advanced Configuration') return <details className="report-detail-group fw-expander" key={group.title}><summary>{group.title} ({group.fields.length})</summary><div className="fw-expander-body">{fields}</div></details>
        if (group.title === 'Identity' && duplicateIdentity) return <details className="report-detail-group identity-compact" key={group.title}><summary>Identity ({group.fields.length} fields)</summary>{fields}</details>
        return <section className="report-detail-group fw-card" key={group.title}><h4>{group.title}</h4>{fields}</section>
      })
  const duplicateIdentity = Boolean(identityKey && groups.some((group) => group.title === 'Identity' && group.fields.some(([key, value]) => key === identityKey && String(value) === displayIdentity)))
  return <dialog ref={ref} className={`report-details fw-inspector-drawer${mobile ? ' report-details-mobile' : ''}`} aria-label={title} onCancel={(event) => {
    event.preventDefault()
    if (!closeRequested.current) { closeRequested.current = true; onClose() }
  }} onKeyDown={(event) => {
    if (event.key === 'Escape') {
      event.preventDefault()
      if (!closeRequested.current) { closeRequested.current = true; onClose() }
      return
    }
    if (event.key !== 'Tab' || !mobile) return
    const controls = [...event.currentTarget.querySelectorAll<HTMLElement>('button:not(:disabled), summary, [tabindex="0"]')].filter((element) => element.getClientRects().length)
    const first = controls[0], last = controls.at(-1)
    if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus() }
    else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus() }
  }}>
    <div className="finding-inspector-header">
      <div className="fw-drawer-title-block">
        <div className="fw-inspector-eyebrow">{finding ? 'Validation Inspector' : fieldLabel(subsection) || 'Object Inspector'}</div>
        <h3><span className="report-detail-identity">{displayIdentity}</span>{scope != null && <span className="report-detail-scope">{String(scope)}</span>}</h3>
      </div>
      <div className="fw-drawer-header-actions">
        {!finding && (
          <div className="fw-drawer-nav-group" role="group" aria-label="Record navigation" onKeyDown={(event) => {
            if (event.ctrlKey || event.metaKey || event.altKey) return
            if (event.key === 'ArrowUp' && previous) { event.preventDefault(); previous() }
            else if (event.key === 'ArrowDown' && next) { event.preventDefault(); next() }
          }}>
            <span className="fw-drawer-key-hint">↑ / ↓ in navigation · Esc</span>
            <button type="button" className="secondary-button button-compact" disabled={!previous} onClick={previous} aria-label="Previous item" title="Previous (↑)">← Prev</button>
            <button type="button" className="secondary-button button-compact" disabled={!next} onClick={next} aria-label="Next item" title="Next (↓)">Next →</button>
          </div>
        )}
        <button data-close type="button" className="fw-drawer-close-btn" onClick={onClose} aria-label="Close details">×</button>
      </div>
    </div>
    <div className="finding-inspector-content" tabIndex={0}>
      {target && <button type="button" className="finding-object-link" onClick={onNavigate}>View {target.label.toLowerCase()} object →</button>}
      {!finding && subsection === 'address_groups' && <AddressGroupExplorer row={row} onNavigateObject={onNavigateObject} />}
      {!finding && subsection === 'addresses' && typeof row.object_id === 'string' && sourceEvidence && onNavigateObject &&
        (vendor === 'fortigate' || vendor === 'palo_alto') &&
        <ObjectAnalysisDetails key={row.object_id} id={row.object_id} vendor={vendor} sourceEvidence={sourceEvidence} onNavigateObject={onNavigateObject} />}
      {!finding && subsection === 'addresses' && <ObjectReferences row={row} onNavigateObject={onNavigateObject} />}
      {onReturn && <button type="button" className="finding-object-link" onClick={onReturn}>← Back to profile</button>}
      {profile ? <SecurityProfileDetails key={String(row.object_id)} row={row} vendor={vendor} subsection={subsection}
        navigate={onNavigateObject} advanced={renderGroups} /> : <>
        {!finding && Array.isArray(row.profile_dependencies) && <SecurityProfileReferences row={row} navigate={onNavigateObject} />}
        {renderGroups()}
      </>}
      {!finding && Boolean(row.identity_reference_coverage) && typeof row.object_id === 'string' && (vendor === 'fortigate' || vendor === 'palo_alto') &&
        <IdentityReferences key={row.object_id} vendor={vendor} source={sourceEvidence} subsection={subsection}
          objectId={row.object_id} count={Number(row.identity_reference_count ?? 0)}
          occurrences={Number(row.identity_reference_occurrences ?? 0)} unresolved={Number(row.identity_unresolved_count ?? 0)}
          navigate={onNavigateObject} />}
      {target && <section className="finding-object-target fw-card"><h4>{target.label} object</h4>{target.rows.length ? target.rows.map((value, index) => <ReportValue key={index} value={safeValue(value)} />) : <p>No matching object was included in this report.</p>}</section>}
    </div>
  </dialog>
}

