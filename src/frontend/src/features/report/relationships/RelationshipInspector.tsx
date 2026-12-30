import { useState } from 'react'
import { useRelationshipEvidence } from './useRelationshipEvidence'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchPolicyRelationships } from '../../source/sourceApi'
import type { ReportRow } from '../reportFormatting'
import { RelationshipViewer } from './RelationshipViewer'
import { natMappings, needsReferenceEvidence, policyRelationshipModel } from './policyModel'
import styles from './RelationshipViewer.module.css'
import { routePath, routeRelationshipModel } from './routeModel'
import { RouteEvidencePath } from './RouteEvidencePath'
import { isSystemRelationshipSection, systemRelationshipModel } from './systemModel'

function natStatusLabel(row: ReportRow): { label: string; tone: 'allow' | 'muted' } | null {
  const raw = String(row.nat ?? row.status ?? '').trim().toLowerCase()
  if (raw === 'enable' || raw === 'enabled' || raw === 'true') return { label: 'Enabled', tone: 'allow' }
  if (raw === 'disable' || raw === 'disabled' || raw === 'false') return { label: 'Disabled', tone: 'muted' }
  return null
}

function isRuntimeDependentTranslation(translated: string, detail: string): boolean {
  return /runtime|dynamic|pppoe|outgoing interface/i.test(`${translated} ${detail}`)
}

export function RelationshipInspector({ vendor, section, row, sourceEvidence, navigate, inline = false, expanded = false }: {
  vendor: 'fortigate' | 'palo_alto'; section: string; row: ReportRow; sourceEvidence?: SourceEvidence | null
  navigate?: (id: string, section: string) => void
  inline?: boolean
  expanded?: boolean
}) {
  const [open, setOpen] = useState(false)
  const id = typeof row.object_id === 'string' ? row.object_id : ''
  const system = isSystemRelationshipSection(vendor, section)
  const needsEvidence = needsReferenceEvidence(vendor, section)
  const { data, error, loading, retry } = useRelationshipEvidence((inline || open) && needsEvidence, vendor, sourceEvidence, section, id, fetchPolicyRelationships)
  const edges = data?.edges ?? []
  const mappings = natMappings(vendor, section, row)
  const natStatus = mappings.length ? natStatusLabel(row) : null

  const headerSlot = (section === 'routes' || mappings.length > 0) ? (
    <>
      {section === 'routes' && <RouteEvidencePath steps={routePath(vendor, row)} />}
      {mappings.length > 0 && (
        <section className={styles.translation} aria-label="NAT configuration">
          <div className={styles.translationHeader}>
            <h3 className={styles.translationTitle}>
              <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d="M2.5 5.5h11m-2.5-2.5 2.5 2.5L11 8M13.5 10.5h-11m2.5-2.5-2.5 2.5L5 13" />
              </svg>
              NAT configuration
            </h3>
            {natStatus && <span className={styles.status} data-tone={natStatus.tone}>{natStatus.label}</span>}
          </div>
          {mappings.map((map, i) => {
            const isVip = section === 'vips'
            const runtimeDependent = !isVip && isRuntimeDependentTranslation(map.translated, map.detail)
            const translatedValue = (map.translated === 'Not reported' && runtimeDependent)
              ? 'Runtime dependent'
              : map.translated
            return (
              <div key={i} className={styles.translationCard}>
                <p className={styles.translationKind}>{isVip ? 'Destination NAT' : map.label === 'Policy NAT settings' ? 'Source NAT' : map.label}</p>
                <div className={styles.mapping}>
                  <div>
                    <small>{isVip ? 'External address' : 'Original source'}</small>
                    <strong>{map.original}</strong>
                  </div>
                  <span aria-hidden="true">→</span>
                  <div>
                    <small>{isVip ? 'Mapped address' : 'Translated source'}</small>
                    <strong data-tone={runtimeDependent ? 'review' : undefined}>{translatedValue}</strong>
                  </div>
                </div>
                {map.detail && <p className={styles.note}>{map.detail}</p>}
                {needsEvidence && (!id || !sourceEvidence || loading || error) && (
                  <p className={styles.note}>Configured mapping only; effective translation is not evaluated.</p>
                )}
              </div>
            )
          })}
        </section>
      )}
    </>
  ) : undefined

  const headerSlotLabel = section === 'routes' ? 'Route path' : 'NAT configuration'

  const content = (inline || open) && (
    <>
      {system && <RelationshipViewer key={id + ':' + section} model={systemRelationshipModel(vendor, section, row, edges)} navigate={navigate} expanded={expanded} headerSlot={headerSlot} headerSlotLabel={headerSlotLabel} />}
      {needsEvidence && (!id || !sourceEvidence) ? (
        <>
          {headerSlot}
          <p role="status">Scoped reference evidence is unavailable for this record.</p>
        </>
      ) : loading ? (
        <>
          {headerSlot}
          <p role="status">Loading relationship evidence…</p>
        </>
      ) : error ? (
        <>
          {headerSlot}
          <div role="alert"><p>{error}</p><button type="button" className="secondary-button button-compact" onClick={retry}>Retry</button></div>
        </>
      ) : system ? null : (
        <RelationshipViewer
          key={id + ':' + section}
          model={section === 'routes' ? routeRelationshipModel(vendor, row, edges) : policyRelationshipModel(vendor, section, row, edges)}
          navigate={navigate}
          expanded={expanded}
          headerSlot={headerSlot}
          headerSlotLabel={headerSlotLabel}
        />
      )}
    </>
  )

  return inline ? content : (
    <details className="report-detail-group ui-collapsible" onToggle={e => setOpen(e.currentTarget.open)}>
      <summary className="ui-collapsible-summary"><span>{system ? (section.startsWith('ha_config') ? 'HA relationships' : 'Management access relationships') : 'Relationships'}</span></summary>
      <div className="ui-collapsible-body">{content}</div>
    </details>
  )
}
