import './SecurityAuditPanel.css'
import { useEffect, useMemo, useState } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { SecurityAuditResponse } from '../source/types'
import { fetchSecurityAudit } from '../source/sourceApi'
import { downloadCsvRows } from './presentation/columns'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { TabBar } from '../../components/templates/TabBar'
import { ToolbarDisclosure } from '../../components/templates/ToolbarDisclosure'
import { FilterToolbar } from '../../components/templates/FilterToolbar'
import { auditSeverityBadge, certStatusBadge, sortCertificates } from './presentation/securityAudit'
export { PublicExposureCard } from './components/PublicExposureCard'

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
  const [activeSection, setActiveSection] = useState<'findings' | 'certificates' | 'hygiene'>('findings')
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
      (!q || [row.severity, row.category, row.count, row.details].some(value => String(value ?? '').toLowerCase().includes(q)))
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
          { id: 'certificates', label: `Certificates (${audit.certificates.length})`, domId: 'audit-tab-certificates', ariaControls: 'audit-certificates' },
          { id: 'hygiene', label: 'Rule Hygiene', domId: 'audit-tab-hygiene', ariaControls: 'audit-rule-hygiene' },
        ]}
        activeId={activeSection}
        onChange={id => setActiveSection(id as 'findings' | 'certificates' | 'hygiene')}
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
                    filteredFindings as Record<string, unknown>[],
                    `${vendor}_quick_security_audit.csv`,
                  )}>CSV</button>
              ) : undefined}
            />
          </>}
        {!findings.length ? (
          <p className="audit-ok">No risky ANY-ANY rules, unprotected allow rules, weak VPN crypto, or unused objects detected.</p>
        ) : !filteredFindings.length ? (
          <p className="audit-card-sub">No findings match the current search or severity filter.</p>
        ) : (
          <div className="report-table-wrap audit-table-wrap" tabIndex={0} role="region" aria-label="Security findings">
            <table className="report-table fw-table report-static-table">
              <thead>
                <tr><th>Severity</th><th>Category</th><th className="fw-cell-num">Count</th><th>Details</th></tr>
              </thead>
              <tbody>
                {filteredFindings.map((finding, idx) => (
                  <tr key={`${finding.category}-${idx}`}>
                    <td className="fw-cell-nowrap">
                      <span className={`fw-badge fw-badge-${auditSeverityBadge(finding.severity)}`}>{finding.severity}</span>
                    </td>
                    <td className="audit-cell-primary">{finding.category}</td>
                    <td className="fw-cell-num">{finding.count}</td>
                    <td>{finding.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
          <div className="audit-table-footer" role="status">{filteredFindings.length} of {findings.length} findings</div>
        </>}
      </section>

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
        ) : !visibleCerts.length ? (
          <p className="audit-ok">
            {certFilter.trim()
              ? 'No certificates match the current search filter.'
              : 'No expired or expiring certificates detected.'}
          </p>
        ) : (
          <>
            <div className="report-table-wrap audit-table-wrap" tabIndex={0} role="region" aria-label="Certificates">
              <table className="report-table fw-table report-static-table">
                <thead>
                  <tr><th>Status</th><th>Name</th><th>Store / Scope</th><th>Common Name</th><th>SAN / FQDN</th><th>Issuer</th><th>Expires</th><th className="fw-cell-num">Days Left</th></tr>
                </thead>
                <tbody>
                  {visibleCerts.map((cert, idx) => (
                    <tr key={`${cert.store}-${cert.name}-${idx}`}>
                      <td className="fw-cell-nowrap">
                        <span className={`fw-badge fw-badge-${certStatusBadge(cert.status)}`}>{cert.status}</span>
                      </td>
                      <td className="fw-cell-mono">{cert.name}</td>
                      <td>{cert.store}</td>
                      <td className="fw-cell-mono">{cert.common_name}</td>
                      <td className="fw-cell-mono">{cert.san}</td>
                      <td>{cert.issuer}</td>
                      <td className="fw-cell-mono fw-cell-nowrap">{cert.expires}</td>
                      <td className="fw-cell-num">{cert.days_left}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="audit-table-footer">
              <span>Showing {visibleCerts.length} of {audit.certificates.length} certificates</span>
            </div>
          </>
        )}
        </>}
      </section>

      <section id="audit-rule-hygiene" className="audit-section" role="tabpanel" aria-labelledby="audit-tab-hygiene" hidden={activeSection !== 'hygiene'} tabIndex={0}>
        {activeSection === 'hygiene' && <>
          <p className="audit-card-sub">{unused} unused objects · {disabled} disabled rules · {broad} broad rules · {extra} expired schedules / unlogged</p>
          {!availableHygieneTabs.length ? (
            <p className="audit-ok">No rule hygiene issues or unused objects detected.</p>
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
                  {!filteredHygieneIssues.length ? (
                    <p className="audit-card-sub">No hygiene issues match the current filter.</p>
                  ) : (
                    <div className="report-table-wrap audit-table-wrap" tabIndex={0} role="region" aria-label="Hygiene issues">
                      <table className="report-table fw-table report-static-table">
                        <thead>
                          <tr><th>Severity</th><th>Finding</th><th>Target</th><th>Details</th></tr>
                        </thead>
                        <tbody>
                          {filteredHygieneIssues.map((issue, idx) => (
                            <tr key={`${issue.finding}-${issue.target}-${idx}`}>
                              <td className="fw-cell-nowrap"><span className={`fw-badge fw-badge-${issue.tone === 'danger' ? 'deny' : 'warn'}`}>{issue.severity}</span></td>
                              <td className="audit-cell-primary">{issue.finding}</td>
                              <td className="fw-cell-mono">{issue.target}</td>
                              <td>{issue.details}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                  <div className="audit-table-footer" role="status">{filteredHygieneIssues.length} of {hygieneIssuesCount} hygiene issues</div>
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
                  {!filteredUnusedObjects.length ? (
                    <p className="audit-card-sub">No unused objects match the current filter.</p>
                  ) : (
                    <>
                      <div className="report-table-wrap audit-table-wrap" tabIndex={0} role="region" aria-label="Unused objects">
                        <table className="report-table fw-table report-static-table">
                          <thead>
                            <tr><th>Category</th><th>Name</th><th>Scope</th><th>Value</th></tr>
                          </thead>
                          <tbody>
                            {filteredUnusedObjects.map((obj, idx) => (
                              <tr key={`${obj.category}-${obj.scope}-${obj.name}-${idx}`}>
                                <td>{obj.category}</td>
                                <td className="fw-cell-mono">{obj.name}</td>
                                <td>{obj.scope}</td>
                                <td className="fw-cell-mono">{obj.value}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                      <div className="audit-table-footer">
                        <span>Showing {filteredUnusedObjects.length} of {unusedObjectsCount} unused objects</span>
                      </div>
                    </>
                  )}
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
