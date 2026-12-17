import { useState, type ReactNode } from 'react'
import { defaultColumns, fieldLabel } from '../presentation/columns'
import { cellSummary, safeValue, type ReportRow } from '../reportFormatting'
import styles from './SecurityProfiles.module.css'
import { RelationshipViewer } from '../relationships/RelationshipViewer'
import { securityProfileRelationshipModel } from '../relationships/identityProfileModel'

type Navigate = (id: string, section: string) => void
export function SecurityProfileReferences({ row, subsection = '', navigate }: { row: ReportRow; subsection?: string; navigate?: Navigate }) {
  const [open, setOpen] = useState(false)
  const dependencies = Array.isArray(row.profile_dependencies) ? row.profile_dependencies.length : 0
  const groups = Array.isArray(row.referencing_profile_groups) ? row.referencing_profile_groups.length : 0
  const policies = row.policy_references ?? row.rule_references
  if (!Array.isArray(row.profile_dependencies) && !Array.isArray(row.referencing_policies) && !Array.isArray(row.referencing_profile_groups)) return null
  return <details className="report-detail-group fw-expander" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Security profile relationships</summary>
    <div className="fw-expander-body">
      <p>{dependencies.toLocaleString()} assigned references · {groups.toLocaleString()} referencing groups{policies != null ? ' · ' + String(policies) + ' referencing policies / rules' : ''}</p>
      {row.reference_coverage != null && <p>{String(row.usage_status ?? 'Unverified')} · {String(row.reference_coverage)}. Configured assignments only.</p>}
      {open && <RelationshipViewer key={String(row.object_id ?? row.name ?? '')} model={securityProfileRelationshipModel(row, subsection)} navigate={navigate} />}
    </div>
  </details>
}

function SecurityProfileRuleTable({ title, rows }: { title: string; rows: ReportRow[] }) {
  const keys = ['id', 'name', 'rule', 'severity', 'severities', 'category', 'application', 'protocol', 'file_type', 'direction',
    'cve', 'os', 'location', 'vuln_type', 'threat_name', 'host', 'packet_capture',
    'action', 'status', 'log', 'av_scan', 'ports', 'threat_id', 'source_path']
    .filter(key => rows.some(row => row[key] != null && row[key] !== '' && (!Array.isArray(row[key]) || row[key].length)))
  if (!keys.length) return null
  return <section className="report-detail-group">
    <h4>{title} · {rows.length}</h4>
    <div className={styles.scroll}><table>
      <thead><tr><th>#</th>{keys.map(key => <th key={key}>{fieldLabel(key)}</th>)}</tr></thead>
      <tbody>{rows.map((rule, index) => <tr key={index}><td>{index + 1}</td>
        {keys.map(key => <td key={key}>{Array.isArray(rule[key]) ? rule[key].join(', ') || '—' : cellSummary(rule[key])}</td>)}
      </tr>)}</tbody>
    </table></div>
  </section>
}

export function SecurityProfileDetails({ row, subsection, vendor, navigate, advanced }: {
  row: ReportRow; subsection: string; vendor: string; navigate?: Navigate; advanced: () => ReactNode
}) {
  const [expanded, setExpanded] = useState(false)
  const [source, setSource] = useState(false)
  const keys = [...defaultColumns([row], subsection, vendor), 'signature_filters', 'scan_botnet_connections', 'extended_log',
    'domain_filter_table_resolution', 'domain_filter_table_name']
    .filter(key => !['name', 'scope', 'vdom', 'comment', 'description', 'policy_references', 'rule_references', 'assigned_profiles'].includes(key) && row[key] != null)
  const collections = { entries: 'Configured Rules', rules: 'Configured Rules', rule_details: 'Configured Rules',
    exception_details: 'Exceptions', threat_exceptions: 'Threat Exceptions', ftgd_filters: 'Category Rules',
    protocols: 'Protocol Settings', decoders: 'Protocol Decoders', children: 'Configuration Entries' }
  const description = row.comment ?? row.description
  return <>
    {Boolean(description) && <p>{String(description)}</p>}
    {!!keys.length && <section className="report-detail-group"><h4>Configuration Summary</h4>
      {Array.from(new Set(keys)).map(key => <div className="fw-kv-row" key={key}><span>{fieldLabel(key)}</span>
        <strong>{cellSummary(safeValue(row[key], key))}</strong></div>)}
    </section>}
    {Object.entries(collections).map(([key, title]) => {
      const value = row[key]
      if (!Array.isArray(value) || !value.length || !value.every(item => item && typeof item === 'object')) return null
      return <SecurityProfileRuleTable key={key} title={title} rows={safeValue(value, key) as ReportRow[]} />
    })}
    <SecurityProfileReferences row={row} subsection={subsection} navigate={navigate} />
    <details className="fw-expander" onToggle={event => setExpanded(event.currentTarget.open)}>
      <summary>Advanced Configuration</summary>{expanded && advanced()}
    </details>
    <details className="fw-expander" onToggle={event => setSource(event.currentTarget.open)}>
      <summary>Source Configuration</summary>
      {source && <p>Sanitized source fields from the report.</p>}
      {source && <pre className={styles.scroll}>{JSON.stringify(safeValue(Object.fromEntries(Object.entries(row)
        .filter(([key]) => !(Array.isArray(row.summary_fields) && row.summary_fields.includes(key)) &&
          !['summary_fields', 'Source section', 'referencing_policies', 'referencing_profile_groups', 'profile_dependencies', 'object_id', 'usage_status', 'reference_coverage', 'policy_references', 'rule_references'].includes(key)))), null, 2)}</pre>}
    </details>
  </>
}
