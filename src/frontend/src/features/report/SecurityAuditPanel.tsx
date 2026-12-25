import './SecurityAuditPanel.css'
import { useEffect, useMemo, useState } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { CertificateRow, InboundNatRisk, HygieneIssue, QuickAuditFinding, SecurityAuditResponse, UnusedObjectRow } from '../source/types'
import type { DataTableColumn } from '../../components/common/DataTable'
import { AuditRecordTable } from './AuditRecordTable'
import { fetchSecurityAudit } from '../source/sourceApi'
import { downloadCsvRows } from './presentation/columns'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { TabBar } from '../../components/templates/TabBar'
import { ToolbarDisclosure } from '../../components/templates/ToolbarDisclosure'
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
  { key: 'note', label: 'Assessment', widthPx: 380 },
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
  const [certView, setCertView] = useState<'flagged' | 'all' | null>(null)
  const [certFilter, setCertFilter] = useState('')
  const [hygieneTab, setHygieneTab] = useState<'issues' | 'unused' | 'cli' | null>(null)
  const [hygieneSearch, setHygieneSearch] = useState('')
  const [unusedCategory, setUnusedCategory] = useState('all')
  const [unusedSearch, setUnusedSearch] = useState('')
  const [copiedCli, setCopiedCli] = useState(false)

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

  const effectiveCertView: 'flagged' | 'all' = certView ?? (flaggedCerts.length > 0 ? 'flagged' : 'all')

  const visibleCerts = useMemo(() => {
    const base = effectiveCertView === 'flagged' ? flaggedCerts : sortedCerts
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

  const unusedCategories = useMemo(() => {
    const counts = new Map<string, number>()
    for (const obj of audit?.hygiene.unused_objects ?? []) {
      const cat = String(obj.category || 'Other')
      counts.set(cat, (counts.get(cat) ?? 0) + 1)
    }
    return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  }, [audit?.hygiene.unused_objects])

  const filteredHygieneIssues = useMemo(() => {
    const rows = audit?.hygiene.hygiene_issues ?? []
    const q = hygieneSearch.trim().toLowerCase()
    if (!q) return rows
    return rows.filter((issue) =>
      [issue.severity, issue.finding, issue.target, issue.details]
        .some((val) => String(val ?? '').toLowerCase().includes(q)),
    )
  }, [audit?.hygiene.hygiene_issues, hygieneSearch])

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

  const { unused, disabled, broad, extra } = audit.hygiene.counts

  const hygieneIssuesCount = audit.hygiene.hygiene_issues.length
  const unusedObjectsCount = audit.hygiene.unused_objects.length
  const hasCleanupCli = Boolean(audit.hygiene.cleanup_cli)
  const availableHygieneTabs: Array<{ id: 'issues' | 'unused' | 'cli'; label: string }> = [
    ...(hygieneIssuesCount > 0 ? [{ id: 'issues' as const, label: `Hygiene Issues (${hygieneIssuesCount})` }] : []),
    ...(unusedObjectsCount > 0 ? [{ id: 'unused' as const, label: `Unused Objects (${unusedObjectsCount})` }] : []),
    ...(hasCleanupCli ? [{ id: 'cli' as const, label: 'Cleanup CLI' }] : []),
  ]
  const effectiveHygieneTab =
    hygieneTab && availableHygieneTabs.some((t) => t.id === hygieneTab)
      ? hygieneTab
      : (availableHygieneTabs[0]?.id ?? null)
  const cliLineCount = hasCleanupCli ? audit.hygiene.cleanup_cli.split(/\r?\n/).length : 0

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
        {activeSection === 'findings' && <>
          {findings.length > 0 && <>
            <TabBar compact selectionMode="filter" ariaLabel="Filter findings by severity"
              tabs={[
                { id: 'all', label: `All (${findings.length})` },
                { id: 'High', label: `High (${high_count})` },
                { id: 'Medium', label: `Medium (${med_count})` },
                { id: 'Info', label: `Info (${info_count})` },
              ]}
              activeId={severityFilter}
              onChange={id => setSeverityFilter(id as 'all' | 'High' | 'Medium' | 'Info')}
            />
            <FilterToolbar
              query={findingsSearch}
              onQueryChange={setFindingsSearch}
              placeholder="Search findings…"
              actions={filteredFindings.length > 0 ? (
                <button type="button" className="secondary-button button-compact"
                  onClick={() => downloadCsvRows(
                    ['severity', 'category', 'count', 'details'],
                    filteredFindings.map(row => ({ ...row, details: row.affected_items?.length ? [row.summary, ...row.affected_items].filter(Boolean).join('\n') : row.details })),
                    `${vendor}_quick_security_audit.csv`,
                  )}>CSV</button>
              ) : undefined}
            />
          </>}
        {!findings.length ? (
          <p className="audit-ok">{vendor === 'cisco_ftd' ? 'No findings from the available configuration evidence.' : 'No risky ANY-ANY rules, unprotected allow rules, weak VPN crypto, or unused objects detected.'}</p>
        ) : (
          <AuditRecordTable rows={filteredFindings} columns={FINDING_COLUMNS} identityKey="category"
            ariaLabel="Security findings" totalCount={findings.length} renderDetails={row => <QuickFindingDetails row={row} />}
            emptyMessage="No findings match the current search or severity filter." />
        )}
        </>}
      </section>

      {audit.inbound_nat_risks && <section id="audit-inbound-nat" className="audit-section" role="tabpanel" aria-labelledby="audit-tab-inbound-nat" hidden={activeSection !== 'inbound-nat'} tabIndex={0}>
        {activeSection === 'inbound-nat' && <>
          <p className="audit-card-sub">Configured inbound NAT candidates, not confirmed listening services. One row per VIP.</p>
          {natRisks.length > 0 && <button type="button" className="secondary-button button-compact" onClick={() => downloadCsvRows(NAT_COLUMNS.map(column => column.key), natRisks as Record<string, unknown>[], `${vendor}_inbound_nat_risks.csv`)}>CSV</button>}
          <AuditRecordTable rows={natRisks} columns={NAT_COLUMNS} identityKey="name" ariaLabel="Inbound NAT risks" totalCount={natRisks.length} emptyMessage="No matching public VIP policy candidates detected." />
        </>}
      </section>}
      <section id="audit-certificates" className="audit-section" role="tabpanel" aria-labelledby="audit-tab-certificates" hidden={activeSection !== 'certificates'} tabIndex={0}>
        {activeSection === 'certificates' && <>
          {(expired > 0 || expiring_soon > 0 || no_pem > 0) && (
            <p className="audit-card-sub">{expired} expired · {expiring_soon} expiring · {no_pem} without PEM</p>
          )}
        {audit.certificates.length > 0 && (
          <div className="audit-toolbar-row">
            <TabBar compact selectionMode="filter" ariaLabel="Certificate view"
              tabs={[
                { id: 'flagged', label: `Flagged (${flaggedCerts.length})` },
                { id: 'all', label: `All (${audit.certificates.length})` },
              ]}
              activeId={effectiveCertView}
              onChange={id => setCertView(id as 'flagged' | 'all')}
            />
            <FilterToolbar
              query={certFilter}
              onQueryChange={setCertFilter}
              placeholder="Filter certs by name, CN, SAN, or issuer…"
              actions={visibleCerts.length > 0 ? (
                <button
                  type="button"
                  className="secondary-button button-compact"
                  onClick={() => downloadCsvRows(
                    ['name', 'store', 'common_name', 'san', 'issuer', 'not_before', 'expires', 'days_left', 'status'],
                    visibleCerts as Record<string, unknown>[],
                    `${vendor}_certificates.csv`,
                  )}
                >
                  CSV
                </button>
              ) : undefined}
            />
          </div>
        )}

        {effectiveCertView === 'flagged' && flaggedCerts.length > 0 && (
          <p className="audit-card-sub">
            Certificates that are expired or expiring within 30 days (may impact VPN, HTTPS mgmt, or SSL inspection).
          </p>
        )}

        {!audit.certificates.length ? (
          <p className="audit-card-sub">No certificates found in this configuration.</p>
        ) : (
          <AuditRecordTable rows={visibleCerts} columns={CERTIFICATE_COLUMNS} identityKey="name"
            ariaLabel="Certificates" totalCount={audit.certificates.length}
            emptyMessage={certFilter.trim()
              ? 'No certificates match the current search filter.'
              : 'No expired or expiring certificates detected.'} />
        )}
        </>}
      </section>

      <section id="audit-rule-hygiene" className="audit-section" role="tabpanel" aria-labelledby="audit-tab-hygiene" hidden={activeSection !== 'hygiene'} tabIndex={0}>
        {activeSection === 'hygiene' && <>
          <p className="audit-card-sub">{vendor === 'cisco_ftd' ? <>{disabled} disabled rules · {broad} broad rules · {extra} unlogged rules</> : <>{unused} potential unused objects · {disabled} disabled rules · {broad} broad rules · {extra} expired schedules / unlogged</>}</p>
          {!availableHygieneTabs.length ? (
            <p className="audit-ok">{vendor === 'cisco_ftd' ? 'No rule hygiene findings from the available evidence.' : 'No rule hygiene issues or unused objects detected.'}</p>
          ) : (
            <>
              <TabBar
                compact
                ariaLabel="Rule hygiene views"
                tabs={availableHygieneTabs.map(tab => ({ ...tab, domId: `audit-hygiene-tab-${tab.id}`, ariaControls: `audit-hygiene-panel-${tab.id}` }))}
                activeId={effectiveHygieneTab ?? ''}
                onChange={id => setHygieneTab(id as 'issues' | 'unused' | 'cli')}
              />

              {availableHygieneTabs.some(tab => tab.id === 'issues') && (
                <div className="audit-subtab-panel" id="audit-hygiene-panel-issues" role="tabpanel" aria-labelledby="audit-hygiene-tab-issues" hidden={effectiveHygieneTab !== 'issues'} tabIndex={0}>
                  {effectiveHygieneTab === 'issues' && <>
                  <FilterToolbar
                    query={hygieneSearch}
                    onQueryChange={setHygieneSearch}
                    placeholder="Filter hygiene issues…"
                    actions={filteredHygieneIssues.length > 0 ? (
                      <button type="button" className="secondary-button button-compact"
                        onClick={() => downloadCsvRows(
                          ['severity', 'finding', 'target', 'details'],
                          filteredHygieneIssues as Record<string, unknown>[],
                          `${vendor}_hygiene_issues.csv`,
                        )}>CSV</button>
                    ) : undefined}
                  />
                  <AuditRecordTable rows={filteredHygieneIssues} columns={HYGIENE_COLUMNS} identityKey="finding"
                    ariaLabel="Hygiene issues" totalCount={hygieneIssuesCount}
                    emptyMessage="No hygiene issues match the current filter." />
                  </>}
                </div>
              )}

              {availableHygieneTabs.some(tab => tab.id === 'unused') && (
                <div className="audit-subtab-panel" id="audit-hygiene-panel-unused" role="tabpanel" aria-labelledby="audit-hygiene-tab-unused" hidden={effectiveHygieneTab !== 'unused'} tabIndex={0}>
                  {effectiveHygieneTab === 'unused' && <>
                  <div className="audit-toolbar-row">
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
                      actions={filteredUnusedObjects.length > 0 ? (
                        <button
                          type="button"
                          className="secondary-button button-compact"
                          onClick={() => downloadCsvRows(
                            ['category', 'name', 'scope', 'value'],
                            filteredUnusedObjects as Record<string, unknown>[],
                            `${vendor}_unused_objects.csv`,
                          )}
                        >
                          CSV
                        </button>
                      ) : undefined}
                    />
                  </div>
                  <p className="audit-card-sub">No known references found in the available configuration. Verify reference coverage and live usage before deleting any object.</p>
                  <AuditRecordTable rows={filteredUnusedObjects} columns={UNUSED_COLUMNS} identityKey="name"
                    ariaLabel="Unused objects" totalCount={unusedObjectsCount}
                    emptyMessage="No unused objects match the current filter." />
                  </>}
                </div>
              )}

              {availableHygieneTabs.some(tab => tab.id === 'cli') && (
                <div className="audit-subtab-panel" id="audit-hygiene-panel-cli" role="tabpanel" aria-labelledby="audit-hygiene-tab-cli" hidden={effectiveHygieneTab !== 'cli'} tabIndex={0}>
                  {effectiveHygieneTab === 'cli' && <>
                  <div className="audit-cli-wrap">
                    <div className="audit-cli-header">
                      <span className="audit-card-sub">
                        Draft FortiOS Cleanup CLI — review before applying ({cliLineCount} lines)
                      </span>
                      <button type="button" className="secondary-button button-compact" onClick={() => void handleCopyCli()}>
                        {copiedCli ? 'Copied' : 'Copy CLI'}
                      </button>
                    </div>
                    <pre className="audit-cli-pre">{audit.hygiene.cleanup_cli}</pre>
                  </div>
                  </>}
                </div>
              )}
            </>
          )}
        </>}
      </section>
    </div>
  )
}
