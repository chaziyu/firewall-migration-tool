import { useState, type ReactNode } from 'react'
import { defaultColumns, fieldLabel } from '../presentation/columns'
import { cellSummary, safeValue, type ReportRow } from '../reportFormatting'
import styles from './SecurityProfiles.module.css'

type Navigate = (id: string, section: string) => void
type Link = { name: string; section: string; object_id?: string; status: string; scope?: string; assignments?: string[] }

function LinkName({ link, navigate }: { link: Link; navigate?: Navigate }) {
  const id = link.object_id
  const label = link.name || fieldLabel(link.section)
  return id && navigate ? <button type="button" className="finding-object-link"
    onClick={() => navigate(id, link.section)}>{label}</button> : <>{label}</>
}

export function SecurityProfileReferences({ row, navigate }: { row: ReportRow; navigate?: Navigate }) {
  const dependencies = row.profile_dependencies as Link[] | undefined
  const policies = row.referencing_policies as Link[] | undefined
  return <>
    {!!dependencies?.length && <section className="report-detail-group fw-card"><h4>Assigned Profiles</h4>
      {dependencies.map((link, index) => <div key={index} className="fw-kv-row">
        <span>{fieldLabel(link.section)}</span>
        <span><LinkName link={link} navigate={navigate} /> {!link.object_id && ' · ' + link.status}</span>
      </div>)}
    </section>}
    {policies && <section className="report-detail-group fw-card">
      <h4>{row.rule_references != null ? 'Referencing Rules' : 'Referencing Policies'} · {String(row.policy_references ?? row.rule_references)}</h4>
      <p>{String(row.usage_status)} · {String(row.reference_coverage)}. Configured assignments only.</p>
      {!!policies.length && <div className={styles.scroll}><table>
        <thead><tr><th>Policy</th><th>Scope</th><th>Assignment</th><th>Status</th></tr></thead>
        <tbody>{policies.map((link, index) => <tr key={index}>
          <td><LinkName link={link} navigate={navigate} /></td><td>{link.scope}</td>
          <td>{link.assignments?.join(' + ')}</td><td>{link.status}</td>
        </tr>)}</tbody>
      </table></div>}
    </section>}
  </>
}

function SecurityProfileRuleTable({ title, rows }: { title: string; rows: ReportRow[] }) {
  const keys = ['id', 'name', 'rule', 'severity', 'severities', 'category', 'application', 'protocol', 'file_type', 'direction',
    'cve', 'os', 'location', 'vuln_type', 'threat_name', 'host', 'packet_capture',
    'action', 'status', 'log', 'av_scan', 'ports', 'threat_id', 'source_path']
    .filter(key => rows.some(row => row[key] != null && row[key] !== '' && (!Array.isArray(row[key]) || row[key].length)))
  if (!keys.length) return null
  return <section className="report-detail-group fw-card">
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
    {!!keys.length && <section className="report-detail-group fw-card"><h4>Configuration Summary</h4>
      {Array.from(new Set(keys)).map(key => <div className="fw-kv-row" key={key}><span>{fieldLabel(key)}</span>
        <strong>{cellSummary(safeValue(row[key], key))}</strong></div>)}
    </section>}
    {Object.entries(collections).map(([key, title]) => {
      const value = row[key]
      if (!Array.isArray(value) || !value.length || !value.every(item => item && typeof item === 'object')) return null
      return <SecurityProfileRuleTable key={key} title={title} rows={safeValue(value, key) as ReportRow[]} />
    })}
    <SecurityProfileReferences row={row} navigate={navigate} />
    <details className="fw-expander" onToggle={event => setExpanded(event.currentTarget.open)}>
      <summary>Advanced Configuration</summary>{expanded && advanced()}
    </details>
    <details className="fw-expander" onToggle={event => setSource(event.currentTarget.open)}>
      <summary>Source Configuration</summary>
      {source && <p>Sanitized source fields from the report.</p>}
      {source && <pre className={styles.scroll}>{JSON.stringify(safeValue(Object.fromEntries(Object.entries(row)
        .filter(([key]) => !(Array.isArray(row.summary_fields) && row.summary_fields.includes(key)) &&
          !['summary_fields', 'Source section', 'referencing_policies', 'profile_dependencies', 'object_id', 'usage_status', 'reference_coverage', 'policy_references', 'rule_references'].includes(key)))), null, 2)}</pre>}
    </details>
  </>
}
