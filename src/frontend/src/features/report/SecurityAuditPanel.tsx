import './SecurityAuditPanel.css'
import { useEffect, useMemo, useState } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { CertificateRow, InboundNatRisk, HygieneIssue, QuickAuditFinding, SecurityAuditResponse, UnusedObjectRow } from '../source/types'
import type { DataTableColumn } from '../../components/common/DataTable'
import { AuditRecordTable } from './AuditRecordTable'
import { fetchSecurityAudit } from '../source/sourceApi'
import { downloadCsvRows } from './presentation/columns'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { TabBar } from '../../components/templates/TabBar'
import { ToolbarDisclosure } from '../../components/templates/ToolbarDisclosure'
import { ReportTableLayout } from '../../components/templates/ReportTableLayout'
import { FilterToolbar } from '../../components/templates/FilterToolbar'
import { auditSeverityTone, certificateStatusTone, sortCertificates } from './presentation/securityAudit'
export { PublicExposureCard } from './components/PublicExposureCard'

const FINDING_COLUMNS: DataTableColumn<QuickAuditFinding>[] = [
  { key: 'severity', label: 'Severity', widthPx: 100, renderCell: row => <span className={`inventory-tone-${auditSeverityTone(row.severity)}`}>{row.severity}</span> },
  { key: 'category', label: 'Finding', widthPx: 280 },
  { key: 'count', label: 'Count', widthPx: 80, renderCell: row => <span className="audit-number">{row.count}</span> },
  { key: 'details', label: 'Affected / Summary', widthPx: 500,
    cellText: row => row.affected_items?.length
      ? row.affected_items[0] + (row.affected_items.length > 1 ? ` (+${row.affected_items.length - 1} more)` : '')
      : row.summary ?? row.details,
    renderCell: (_row, _index, text) => <span className="audit-finding-preview">{text}</span>,
  },
]

export function QuickFindingDetails({ row }: { row: QuickAuditFinding }) {
  return <div className="audit-finding-details">
    <div className="audit-finding-meta">
      <span className={`inventory-tone-${auditSeverityTone(row.severity)}`}>{row.severity}</span>
      <span>{row.count} affected</span>
    </div>
    {row.summary && <p>{row.summary}</p>}
    {row.affected_items?.length ? <>
      <h4>Affected objects</h4>
      <ul className="audit-affected-list">
        {row.affected_items.map((item, index) => <li key={index}>{item}</li>)}
      </ul>
    </> : <p className="audit-finding-legacy">{row.details}</p>}
  </div>
}

const NAT_COLUMNS: DataTableColumn<InboundNatRisk>[] = [
  { key: 'severity', label: 'Severity', widthPx: 90, renderCell: row => <span className={`inventory-tone-${auditSeverityTone(row.severity)}`}>{row.severity}</span> },
  { key: 'name', label: 'VIP', widthPx: 220, mono: true },
  { key: 'vdom', label: 'VDOM', widthPx: 90 },
  { key: 'interface', label: 'Ingress', widthPx: 110 },
  { key: 'ip', label: 'External IP', widthPx: 130, mono: true },
  { key: 'mapped_ip', label: 'Mapped IP', widthPx: 130, mono: true },
  { key: 'mapping', label: 'Mapping', widthPx: 170 },
  { key: 'services', label: 'Policy services', widthPx: 180 },
  { key: 'policies', label: 'Policies', widthPx: 100 },
  { key: 'note', label: 'Assessment', headerTitle: 'Configured inbound NAT candidates, not confirmed listening services. One row per VIP.', widthPx: 380 },
]

const CERTIFICATE_COLUMNS: DataTableColumn<CertificateRow>[] = [
  { key: 'status', label: 'Status', widthPx: 115, renderCell: row => <span className={`inventory-tone-${certificateStatusTone(row.status)}`}>{row.status}</span> },
  { key: 'name', label: 'Name', widthPx: 190, mono: true },
  { key: 'store', label: 'Store / Scope', widthPx: 120 },
  { key: 'common_name', label: 'Common Name', widthPx: 200, mono: true },
  { key: 'san', label: 'SAN / FQDN', widthPx: 260, mono: true },
  { key: 'issuer', label: 'Issuer', widthPx: 180 },
  { key: 'expires', label: 'Expires', widthPx: 120, mono: true },
  { key: 'days_left', label: 'Days Left', widthPx: 85, renderCell: (_row, _index, text) => <span className="audit-number">{text}</span> },
]

const HYGIENE_COLUMNS: DataTableColumn<HygieneIssue>[] = [
  { key: 'severity', label: 'Severity', widthPx: 100, renderCell: row => <span className={`inventory-tone-${auditSeverityTone(row.severity)}`}>{row.severity}</span> },
  { key: 'finding', label: 'Finding', widthPx: 240 },
  { key: 'target', label: 'Target', widthPx: 280, mono: true },
  { key: 'details', label: 'Details', widthPx: 360 },
]

const UNUSED_COLUMNS: DataTableColumn<UnusedObjectRow>[] = [
  { key: 'category', label: 'Category', widthPx: 160 },
  { key: 'name', label: 'Name', widthPx: 280, mono: true },
  { key: 'scope', label: 'Scope', widthPx: 100 },
  { key: 'value', label: 'Value', widthPx: 360, mono: true },
]

type CertificateView = 'flagged' | 'all' | 'Expired' | 'Expiring Soon' | 'No PEM'

function severityRank(value: string): number {
  const severity = value.toLowerCase()
  return ['critical', 'high', 'error'].includes(severity) ? 0
    : ['medium', 'warning', 'warn'].includes(severity) ? 1 : 2
}

function matchesAuditQuery(query: string, values: unknown[]): boolean {
  const q = query.trim().toLowerCase()
  return !q || values.some(value => String(value ?? '').toLowerCase().includes(q))
}

export function SecurityAuditPanel({
  vendor,
  sourceEvidence,
  initialAudit = null,
  managedExternally = false,
  externalLoading = false,
  externalError = null,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
  liveDeviceAccess?: boolean
  initialAudit?: SecurityAuditResponse | null
  managedExternally?: boolean
  externalLoading?: boolean
  externalError?: string | null
}) {
  const [auditState, setAuditState] = useState<{
    vendor: string
    sourceEvidence: SourceEvidence
    data: SecurityAuditResponse | null
    error: string | null
  } | null>(null)
  const [activeSection, setActiveSection] = useState<'findings' | 'certificates' | 'hygiene' | 'inbound-nat'>('findings')
  const [findingsSearch, setFindingsSearch] = useState('')
  const [severityFilter, setSeverityFilter] = useState<'all' | 'High' | 'Medium' | 'Info'>('all')
  const [certView, setCertView] = useState<CertificateView | null>(null)
  const [certFilter, setCertFilter] = useState('')
  const [hygieneTab, setHygieneTab] = useState<'issues' | 'unused' | 'cli' | null>(null)
  const [hygieneSearch, setHygieneSearch] = useState('')
  const [unusedCategory, setUnusedCategory] = useState('all')
  const [unusedSearch, setUnusedSearch] = useState('')
  const [copiedCli, setCopiedCli] = useState(false)
  const [natSearch, setNatSearch] = useState('')
  const [natSeverity, setNatSeverity] = useState('all')
  const [natScope, setNatScope] = useState('all')
  const [hygieneSeverity, setHygieneSeverity] = useState('all')
  const [hygieneFinding, setHygieneFinding] = useState('all')
  const [hiddenColumns, setHiddenColumns] = useState<Record<string, string[]>>({})

  function columnPicker<T extends object>(key: string, columns: DataTableColumn<T>[], identityKey: string) {
    const hidden = hiddenColumns[key] ?? []
    return <ToolbarDisclosure label={`Columns (${columns.length - hidden.length})`} align="end">
      {columns.map((column, index) => <label key={column.key}>
        <input type="checkbox" checked={!hidden.includes(column.key)}
          disabled={index === 0 || column.key === identityKey}
          onChange={event => {
            const checked = event.target.checked
            setHiddenColumns(previous => ({
              ...previous,
              [key]: checked ? (previous[key] ?? []).filter(value => value !== column.key)
                : [...(previous[key] ?? []), column.key],
            }))
          }} />
        {column.label}
      </label>)}
      <button type="button" className="filter-clear" onClick={() => setHiddenColumns(previous => ({ ...previous, [key]: [] }))}>Reset columns</button>
    </ToolbarDisclosure>
  }

  const matchingAuditState =
    auditState && auditState.vendor === vendor && auditState.sourceEvidence === sourceEvidence
      ? auditState
      : null
  const audit = initialAudit ?? (managedExternally ? null : matchingAuditState?.data ?? null)
  const loading = managedExternally ? externalLoading : (!initialAudit && !matchingAuditState)
  const error = managedExternally ? externalError : (!initialAudit ? matchingAuditState?.error ?? null : null)

  useEffect(() => {
    if (initialAudit || managedExternally) return
    let active = true
    fetchSecurityAudit(vendor, sourceEvidence)
      .then((res) => {
        if (active) setAuditState({ vendor, sourceEvidence, data: res, error: null })
      })
      .catch((err: unknown) => {
        if (active) {
          setAuditState({
            vendor,
            sourceEvidence,
            data: null,
            error: err instanceof Error ? err.message : 'Security audit failed',
          })
        }
      })
    return () => { active = false }
  }, [vendor, sourceEvidence, initialAudit, managedExternally])

  const sortedCerts = useMemo(
    () => sortCertificates(audit?.certificates ?? []),
    [audit?.certificates],
  )

  const flaggedCerts = useMemo(
    () => sortedCerts.filter((cert) => cert.status === 'Expired' || cert.status === 'Expiring Soon'),
    [sortedCerts],
  )

  const effectiveCertView: CertificateView = certView ?? (flaggedCerts.length > 0 ? 'flagged' : 'all')

  const visibleCerts = useMemo(() => {
    const base = effectiveCertView === 'flagged' ? flaggedCerts : effectiveCertView === 'all' ? sortedCerts : sortedCerts.filter(cert => cert.status === effectiveCertView)
    const q = certFilter.trim().toLowerCase()
    if (!q) return base
    return base.filter((row) =>
      [row.name, row.store, row.vdom, row.common_name, row.san, row.issuer, row.status]
        .some((val) => String(val ?? '').toLowerCase().includes(q)),
    )
  }, [effectiveCertView, flaggedCerts, sortedCerts, certFilter])

  const filteredFindings = useMemo(() => {
    const rows = audit?.quick_audit.findings ?? []
    const q = findingsSearch.trim().toLowerCase()
    return rows.filter(row =>
      (severityFilter === 'all' || row.severity === severityFilter) &&
      (!q || [row.severity, row.category, row.count, row.details, row.summary, ...(row.affected_items ?? [])].some(value => String(value ?? '').toLowerCase().includes(q)))
    )
  }, [audit?.quick_audit.findings, severityFilter, findingsSearch])

  const filteredNatRisks = useMemo(() => (audit?.inbound_nat_risks ?? []).filter(row =>
    (natSeverity === 'all' || row.severity === natSeverity) &&
    (natScope === 'all' || row.vdom === natScope) &&
    matchesAuditQuery(natSearch, Object.values(row))
  ), [audit?.inbound_nat_risks, natSeverity, natScope, natSearch])

  const unusedCategories = useMemo(() => {
    const counts = new Map<string, number>()
    for (const obj of audit?.hygiene.unused_objects ?? []) {
      const cat = String(obj.category || 'Other')
      counts.set(cat, (counts.get(cat) ?? 0) + 1)
    }
    return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  }, [audit?.hygiene.unused_objects])

  const filteredHygieneIssues = useMemo(() =>
    (audit?.hygiene.hygiene_issues ?? []).filter(issue =>
      (hygieneSeverity === 'all' || issue.severity === hygieneSeverity) &&
      (hygieneFinding === 'all' || issue.finding === hygieneFinding) &&
      matchesAuditQuery(hygieneSearch, [issue.severity, issue.finding, issue.target, issue.details])
    ).toSorted((a, b) => severityRank(a.severity) - severityRank(b.severity)),
  [audit?.hygiene.hygiene_issues, hygieneSearch, hygieneSeverity, hygieneFinding])

  const filteredUnusedObjects = useMemo(() => {
    const rows = audit?.hygiene.unused_objects ?? []
    const q = unusedSearch.trim().toLowerCase()
    return rows.filter((obj) => {
      const cat = String(obj.category || 'Other')
      if (unusedCategory !== 'all' && cat !== unusedCategory) return false
      if (!q) return true
      return [obj.category, obj.name, obj.scope, obj.value]
        .some((val) => String(val ?? '').toLowerCase().includes(q))
    })
  }, [audit?.hygiene.unused_objects, unusedCategory, unusedSearch])

  async function handleCopyCli() {
    const cli = audit?.hygiene.cleanup_cli
    if (!cli || typeof navigator === 'undefined' || !navigator.clipboard) return
    try {
      await navigator.clipboard.writeText(cli)
      setCopiedCli(true)
      window.setTimeout(() => setCopiedCli(false), 2000)
    } catch {
      /* Clipboard write is best-effort. */
    }
  }

  if (loading) {
    return (
      <div className="security-audit-panel">
        <LoadingState label="Running security, certificate, and hygiene audit…" />
      </div>
    )
  }
  if (error && !audit) {
    return (
      <div className="security-audit-panel">
        <ErrorBanner message={error} />
      </div>
    )
  }
  if (!audit) return null

  const { high_count, med_count, info_count, findings } = audit.quick_audit
  const natRisks = audit.inbound_nat_risks ?? []

  const { expired, expiring_soon, no_pem } = audit.certificate_summary

  const hygieneIssuesCount = audit.hygiene.hygiene_issues.length
  const unusedObjectsCount = audit.hygiene.unused_objects.length
  const hasCleanupCli = Boolean(audit.hygiene.cleanup_cli)
  const availableHygieneTabs: Array<{ id: 'issues' | 'unused' | 'cli'; label: string }> = [
    ...(hygieneIssuesCount > 0 ? [{ id: 'issues' as const, label: `Hygiene Issues (${hygieneIssuesCount.toLocaleString()})` }] : []),
    ...(unusedObjectsCount > 0 ? [{ id: 'unused' as const, label: `Unused Objects (${unusedObjectsCount.toLocaleString()})` }] : []),
    ...(hasCleanupCli ? [{ id: 'cli' as const, label: 'Cleanup CLI' }] : []),
  ]
  const effectiveHygieneTab =
    hygieneTab && availableHygieneTabs.some((t) => t.id === hygieneTab)
      ? hygieneTab
      : (availableHygieneTabs[0]?.id ?? null)
  const cliLineCount = hasCleanupCli ? audit.hygiene.cleanup_cli.split(/\r?\n/).length : 0
  const hygieneViews = availableHygieneTabs.length > 1 ? <TabBar compact selectionMode="filter"
    ariaLabel="Rule hygiene views" tabs={availableHygieneTabs}
    activeId={effectiveHygieneTab ?? ''}
    onChange={id => setHygieneTab(id as 'issues' | 'unused' | 'cli')} /> : null
  const natSeverities = [...new Set(natRisks.map(row => row.severity))].sort((a, b) => severityRank(a) - severityRank(b))
  const natScopes = [...new Set(natRisks.map(row => row.vdom))].sort()
  const hygieneSeverities = [...new Set(audit.hygiene.hygiene_issues.map(row => row.severity))].sort((a, b) => severityRank(a) - severityRank(b))
  const hygieneFindings = [...new Set(audit.hygiene.hygiene_issues.map(row => row.finding))].sort()
  const natHelp = 'Configured inbound NAT candidates, not confirmed listening services. One row per VIP.'
  const unusedHelp = 'No known references found in the available configuration. Verify reference coverage and live usage before deleting any object.'

  return (
    <div className="security-audit-panel">
      <TabBar ariaLabel="Security Audit subsections"
        tabs={[
          { id: 'findings', label: `Findings (${findings.length})`, domId: 'audit-tab-findings', ariaControls: 'audit-quick-findings' },
          ...(audit.inbound_nat_risks ? [{ id: 'inbound-nat', label: `Inbound NAT Risks (${natRisks.length})`, domId: 'audit-tab-inbound-nat', ariaControls: 'audit-inbound-nat' }] : []),
          { id: 'certificates', label: `Certificates (${audit.certificates.length})`, domId: 'audit-tab-certificates', ariaControls: 'audit-certificates' },
          { id: 'hygiene', label: 'Rule & Object Hygiene', domId: 'audit-tab-hygiene', ariaControls: 'audit-rule-hygiene' },
        ]}
        activeId={activeSection}
        onChange={id => setActiveSection(id as 'findings' | 'certificates' | 'hygiene' | 'inbound-nat')}
      />

      {error && <ErrorBanner message={error} />}

      <section id="audit-quick-findings" className="audit-section" role="tabpanel" aria-labelledby="audit-tab-findings" hidden={activeSection !== 'findings'} tabIndex={0}>
        {activeSection === 'findings' && <ReportTableLayout>
          {findings.length > 0 && <>
            <FilterToolbar
              query={findingsSearch}
              onQueryChange={setFindingsSearch}
              placeholder="Search findings…"
              filters={<ToolbarDisclosure label={severityFilter === 'all' ? 'Filters' : 'Filters (1)'}>
                <label>Severity
                  <select aria-label="Filter findings by severity" value={severityFilter} onChange={event => setSeverityFilter(event.target.value as typeof severityFilter)}>
                    <option value="all">All ({findings.length})</option>
                    <option value="High">High ({high_count})</option>
                    <option value="Medium">Medium ({med_count})</option>
                    <option value="Info">Info ({info_count})</option>
                  </select>
                </label>
                <button type="button" className="filter-clear" onClick={() => setSeverityFilter('all')}>Clear filters</button>
              </ToolbarDisclosure>}
              actions={<>{columnPicker('findings', FINDING_COLUMNS, 'category')}{filteredFindings.length > 0 ? (
                <Button type="button" variant="secondary" size="compact"
                  onClick={() => downloadCsvRows(
                    ['severity', 'category', 'count', 'details'],
                    filteredFindings.map(row => ({ ...row, details: row.affected_items?.length ? [row.summary, ...row.affected_items].filter(Boolean).join('\n') : row.details })),
                    `${vendor}_quick_security_audit.csv`,
                  )}>CSV</Button>
              ) : null}</>}
            />
          </>}
        {!findings.length ? (
          <p className="audit-ok">{vendor === 'cisco_ftd' ? 'No findings from the available configuration evidence.' : 'No risky ANY-ANY rules, unprotected allow rules, weak VPN crypto, or unused objects detected.'}</p>
        ) : (
          <AuditRecordTable rows={filteredFindings} columns={FINDING_COLUMNS} hiddenColumnKeys={hiddenColumns.findings} identityKey="category"
            ariaLabel="Security findings" totalCount={findings.length} renderDetails={row => <QuickFindingDetails row={row} />}
            emptyMessage="No findings match the current search or severity filter." />
        )}
        </ReportTableLayout>}
      </section>

      {audit.inbound_nat_risks && <section id="audit-inbound-nat" className="audit-section" role="tabpanel" aria-labelledby="audit-tab-inbound-nat" hidden={activeSection !== 'inbound-nat'} tabIndex={0}>
        {activeSection === 'inbound-nat' && <ReportTableLayout>
          <FilterToolbar query={natSearch} onQueryChange={setNatSearch} placeholder="Filter inbound NAT risks…"
            filters={<ToolbarDisclosure label={natSeverity === 'all' && natScope === 'all' ? 'Filters' : `Filters (${Number(natSeverity !== 'all') + Number(natScope !== 'all')})`}>
              <label>Severity
                <select aria-label="Inbound NAT severity" value={natSeverity} onChange={event => setNatSeverity(event.target.value)}>
                  <option value="all">All</option>
                  {natSeverities.map(value => <option key={value} value={value}>{value}</option>)}
                </select>
              </label>
              <label>Scope
                <select aria-label="Inbound NAT scope" value={natScope} onChange={event => setNatScope(event.target.value)}>
                  <option value="all">All</option>
                  {natScopes.map(value => <option key={value} value={value}>{value}</option>)}
                </select>
              </label>
              <button type="button" className="filter-clear" onClick={() => { setNatSeverity('all'); setNatScope('all') }}>Clear filters</button>
            </ToolbarDisclosure>}
            actions={<>
              <ToolbarDisclosure label="About" align="end"><p>{natHelp}</p></ToolbarDisclosure>
              {columnPicker('nat', NAT_COLUMNS, 'name')}
              <Button type="button" variant="secondary" size="compact" disabled={!filteredNatRisks.length}
                onClick={() => downloadCsvRows(NAT_COLUMNS.map(column => column.key), filteredNatRisks as Record<string, unknown>[], `${vendor}_inbound_nat_risks.csv`)}>CSV</Button>
            </>}
          />
          <AuditRecordTable rows={filteredNatRisks} columns={NAT_COLUMNS} hiddenColumnKeys={hiddenColumns.nat} identityKey="name" ariaLabel="Inbound NAT risks" totalCount={natRisks.length}
            emptyMessage={natRisks.length ? 'No inbound NAT risks match the current filters.' : 'No matching public VIP policy candidates detected.'} />
        </ReportTableLayout>}
      </section>}
      <section id="audit-certificates" className="audit-section" role="tabpanel" aria-labelledby="audit-tab-certificates" hidden={activeSection !== 'certificates'} tabIndex={0}>
        {activeSection === 'certificates' && <ReportTableLayout>
        {audit.certificates.length > 0 && (
          <FilterToolbar
            query={certFilter}
            onQueryChange={setCertFilter}
            placeholder="Filter certs by name, CN, SAN, or issuer…"
            filters={<ToolbarDisclosure label={effectiveCertView === 'all' ? 'Filters' : 'Filters (1)'}>
              <label>Status
                <select aria-label="Certificate view" value={effectiveCertView} onChange={event => setCertView(event.target.value as CertificateView)}>
                  <option value="all">All ({audit.certificates.length})</option>
                  <option value="flagged">Flagged ({flaggedCerts.length})</option>
                  <option value="Expired">Expired ({expired})</option>
                  <option value="Expiring Soon">Expiring soon ({expiring_soon})</option>
                  <option value="No PEM">Without PEM ({no_pem})</option>
                </select>
              </label>
              <button type="button" className="filter-clear" onClick={() => setCertView('all')}>Clear filters</button>
            </ToolbarDisclosure>}
            actions={<>
              <ToolbarDisclosure label="About" align="end"><p>Flagged certificates are expired or expiring within 30 days. Impact on VPN, HTTPS management or SSL inspection depends on actual certificate usage.</p></ToolbarDisclosure>
              {columnPicker('certificates', CERTIFICATE_COLUMNS, 'name')}
              <Button type="button" variant="secondary" size="compact" disabled={!visibleCerts.length}
                onClick={() => downloadCsvRows(
                  ['name', 'store', 'common_name', 'san', 'issuer', 'not_before', 'expires', 'days_left', 'status'],
                  visibleCerts as Record<string, unknown>[],
                  `${vendor}_certificates.csv`,
                )}>CSV</Button>
            </>}
          />
        )}

        {!audit.certificates.length ? (
          <p className="audit-card-sub">No certificates found in this configuration.</p>
        ) : (
          <AuditRecordTable rows={visibleCerts} columns={CERTIFICATE_COLUMNS} hiddenColumnKeys={hiddenColumns.certificates} identityKey="name"
            ariaLabel="Certificates" totalCount={audit.certificates.length}
            emptyMessage={certFilter.trim() || effectiveCertView !== 'flagged'
              ? 'No certificates match the current filters.'
              : 'No expired or expiring certificates detected.'} />
        )}
        </ReportTableLayout>}
      </section>

      <section id="audit-rule-hygiene" className="audit-section" role="tabpanel" aria-labelledby="audit-tab-hygiene" hidden={activeSection !== 'hygiene'} tabIndex={0}>
        {activeSection === 'hygiene' && <ReportTableLayout categories={hygieneViews}>
          {!availableHygieneTabs.length ? (
            <p className="audit-ok">{vendor === 'cisco_ftd' ? 'No rule hygiene findings from the available evidence.' : 'No rule hygiene issues or unused objects detected.'}</p>
          ) : (
            <>
              {availableHygieneTabs.some(tab => tab.id === 'issues') && (
                <div className="audit-subtab-panel" id="audit-hygiene-panel-issues" role="region" aria-label="Hygiene issues" hidden={effectiveHygieneTab !== 'issues'} tabIndex={0}>
                  {effectiveHygieneTab === 'issues' && <>
                  <FilterToolbar
                    query={hygieneSearch}
                    onQueryChange={setHygieneSearch}
                    placeholder="Filter hygiene issues…"
                    filters={<ToolbarDisclosure label={hygieneSeverity === 'all' && hygieneFinding === 'all' ? 'Filters' : `Filters (${Number(hygieneSeverity !== 'all') + Number(hygieneFinding !== 'all')})`}>
                      <label>Severity
                        <select aria-label="Hygiene severity" value={hygieneSeverity} onChange={event => setHygieneSeverity(event.target.value)}>
                          <option value="all">All</option>
                          {hygieneSeverities.map(value => <option key={value} value={value}>{value}</option>)}
                        </select>
                      </label>
                      <label>Finding
                        <select aria-label="Hygiene finding" value={hygieneFinding} onChange={event => setHygieneFinding(event.target.value)}>
                          <option value="all">All</option>
                          {hygieneFindings.map(value => <option key={value} value={value}>{value} ({audit.hygiene.hygiene_issues.filter(issue => issue.finding === value).length})</option>)}
                        </select>
                      </label>
                      <button type="button" className="filter-clear" onClick={() => { setHygieneSeverity('all'); setHygieneFinding('all') }}>Clear filters</button>
                    </ToolbarDisclosure>}
                    actions={<>{columnPicker('hygiene', HYGIENE_COLUMNS, 'finding')}{filteredHygieneIssues.length > 0 ? (
                      <Button type="button" variant="secondary" size="compact"
                        onClick={() => downloadCsvRows(
                          ['severity', 'finding', 'target', 'details'],
                          filteredHygieneIssues as Record<string, unknown>[],
                          `${vendor}_hygiene_issues.csv`,
                        )}>CSV</Button>
                    ) : null}</>}
                  />
                  <AuditRecordTable rows={filteredHygieneIssues} columns={HYGIENE_COLUMNS} hiddenColumnKeys={hiddenColumns.hygiene} identityKey="finding"
                    ariaLabel="Hygiene issues" totalCount={hygieneIssuesCount}
                    emptyMessage="No hygiene issues match the current filter." />
                  </>}
                </div>
              )}

              {availableHygieneTabs.some(tab => tab.id === 'unused') && (
                <div className="audit-subtab-panel" id="audit-hygiene-panel-unused" role="region" aria-label="Unused objects" hidden={effectiveHygieneTab !== 'unused'} tabIndex={0}>
                  {effectiveHygieneTab === 'unused' && <>
                    <FilterToolbar
                      query={unusedSearch}
                      onQueryChange={setUnusedSearch}
                      placeholder="Filter unused objects by name, scope, or value…"
                      filters={unusedCategories.length > 1 ? (
                        <ToolbarDisclosure label={unusedCategory === 'all' ? 'Filters' : 'Filters (1)'}>
                          <label>Category
                            <select value={unusedCategory} onChange={event => setUnusedCategory(event.target.value)}>
                              <option value="all">All ({unusedObjectsCount})</option>
                              {unusedCategories.map(([category, count]) => <option key={category} value={category}>{category} ({count})</option>)}
                            </select>
                          </label>
                          <button type="button" className="filter-clear" onClick={() => setUnusedCategory('all')}>Clear filters</button>
                        </ToolbarDisclosure>
                      ) : undefined}
                      actions={<>
                        <ToolbarDisclosure label="About" align="end"><p>{unusedHelp}</p></ToolbarDisclosure>
                        {columnPicker('unused', UNUSED_COLUMNS, 'name')}
                        {filteredUnusedObjects.length > 0 ? (
                        <Button
                          type="button"
                          variant="secondary" size="compact"
                          onClick={() => downloadCsvRows(
                            ['category', 'name', 'scope', 'value'],
                            filteredUnusedObjects as Record<string, unknown>[],
                            `${vendor}_unused_objects.csv`,
                          )}
                        >
                          CSV
                        </Button>
                      ) : null}</>}
                    />
                  <AuditRecordTable rows={filteredUnusedObjects} columns={UNUSED_COLUMNS} hiddenColumnKeys={hiddenColumns.unused} identityKey="name"
                    ariaLabel="Unused objects" totalCount={unusedObjectsCount}
                    emptyMessage="No unused objects match the current filter." />
                  </>}
                </div>
              )}

              {availableHygieneTabs.some(tab => tab.id === 'cli') && (
                <div className="audit-subtab-panel" id="audit-hygiene-panel-cli" role="region" aria-label="Cleanup CLI" hidden={effectiveHygieneTab !== 'cli'} tabIndex={0}>
                  {effectiveHygieneTab === 'cli' && <>
                  <div className="audit-cli-wrap">
                    <div className="audit-cli-header">
                      <span className="audit-card-sub">
                        Draft FortiOS Cleanup CLI — review before applying ({cliLineCount} lines)
                      </span>
                      <Button type="button" variant="secondary" size="compact" onClick={() => void handleCopyCli()}>
                        {copiedCli ? 'Copied' : 'Copy CLI'}
                      </Button>
                    </div>
                    <pre className="audit-cli-pre">{audit.hygiene.cleanup_cli}</pre>
                  </div>
                  </>}
                </div>
              )}
            </>
          )}
        </ReportTableLayout>}
      </section>
    </div>
  )
}
