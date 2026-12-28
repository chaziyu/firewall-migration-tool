import { lazy, Suspense } from 'react'
import type { LifecycleCardData, OverviewAssessment, SecurityAuditResponse, SourcePreviewData } from '../../source/types'
import { LifecycleCard } from '../LifecycleCard'
import { PublicExposureCard } from './PublicExposureCard'
import { reportCounts } from '../presentation/columns'
import { reportSectionRowCount } from '../presentation/sectionGrouping'
import { applianceHeroInfo, extendedSystemOverviewItems, haOverviewInfo, overviewPropertyItems, type SystemOverviewItem } from '../presentation/systemOverview'
import { asRecord, safeValue, type ReportRow } from '../reportFormatting'
import { TabBar } from '../../../components/templates/TabBar'
import { PropertyTable } from '../../../components/common/PropertyTable'
import { LoadingState } from '../../../components/common/LoadingState'
import { VENDOR_DISPLAY_NAMES, type Finding, type OverviewMetric } from '../types'

const PacketTracePanel = lazy(() =>
  import('../PacketTracePanel').then((module) => ({ default: module.PacketTracePanel })),
)
const ConfigDiffPanel = lazy(() =>
  import('../ConfigDiffPanel').then((module) => ({ default: module.ConfigDiffPanel })),
)
const RelatedCvesPanel = lazy(() =>
  import('../cve/RelatedCvesPanel').then((module) => ({ default: module.RelatedCvesPanel })),
)

interface OverviewSectionProps {
  data: SourcePreviewData
  sectionsData: ReportRow
  sections: ReturnType<typeof import('../presentation/sectionGrouping').reportSections>
  overviewTab: 'summary' | 'packet_trace' | 'config_diff' | 'related_cves'
  setOverviewTab: (tab: 'summary' | 'packet_trace' | 'config_diff' | 'related_cves') => void
  supportsDiagnosticTools: boolean
  supportsJuniperConfigDiff: boolean
  auditData: SecurityAuditResponse | null
  auditError?: string | null
  overviewData?: OverviewAssessment | null
  overviewLoading?: boolean
  overviewError?: string | null
  onRetryOverview?: () => void
  activeLifecycle: LifecycleCardData | null
  onLifecycleResolved: (lifecycle: LifecycleCardData) => void
  liveDeviceAccess: boolean
  exposureWarnings: Finding[]
  errorCount: number
  warningCount: number
  changeSection: (section: string) => void
  setSourceSection: (subsection: string, section?: string) => void
}

const HERO_DUPLICATE_LABELS = new Set(['Hostname', 'Model', 'Firmware Version', 'Software Version'])

export function OverviewSection({
  data,
  sectionsData,
  sections,
  overviewTab,
  setOverviewTab,
  supportsDiagnosticTools,
  supportsJuniperConfigDiff,
  auditData,
  auditError,
  overviewData,
  overviewLoading = false,
  overviewError,
  onRetryOverview,
  activeLifecycle,
  onLifecycleResolved,
  liveDeviceAccess,
  exposureWarnings,
  errorCount,
  warningCount,
  changeSection,
  setSourceSection,
}: OverviewSectionProps) {
  const summary = asRecord(data.summary)
  const counts = reportCounts(data)
  const vendorDisplayName = VENDOR_DISPLAY_NAMES[String(data.vendor ?? '')] || String(data.vendor || 'Configuration')
  const assessment = overviewData ?? auditData
  const exposure = assessment?.exposure ?? null
  const exposureUnknown = assessment?.exposure_coverage === 'unavailable'
  const systemItems = extendedSystemOverviewItems(data, assessment, activeLifecycle)
  const filteredSystemItems = systemItems.filter((item) => !HERO_DUPLICATE_LABELS.has(item.label))
  const displayItems = overviewPropertyItems(filteredSystemItems.length > 0 ? filteredSystemItems : systemItems)
  const connectivityItems = displayItems.filter(item => item.label === 'Internet Connectivity')
  const displaySystemItems = displayItems.filter(item => item.label !== 'Internet Connectivity').map(item => item.label === 'Local Hard Disk' ? { ...item, label: 'Storage Evidence', detail: [item.detail, item.value ? 'Runtime disk health unverified' : null].filter(Boolean).join(' · ') || null } : item)
  const scopeList = Array.isArray(summary.scopes) && summary.scopes.length > 0 ? summary.scopes.join(', ') : null
  const haInfo = haOverviewInfo(data)
  const heroInfo = applianceHeroInfo(data, vendorDisplayName, activeLifecycle)
  const supportsAssessment = Boolean(data.source_evidence && ['fortigate', 'palo_alto', 'cisco_asa', 'juniper_srx', 'cisco_ftd'].includes(String(data.vendor)))
  const auditFindings = auditData ? auditData.quick_audit.high_count + auditData.quick_audit.med_count : null
  const warningTotal = errorCount + warningCount

  const overviewMetrics: OverviewMetric[] = [
    { label: 'Policies', value: counts.policies, section: 'Policies & NAT', objectSection: 'policies' },
    { label: 'Objects', value: counts.objects, section: 'Objects', objectSection: 'addresses' },
    { label: 'Interfaces', value: counts.interfaces, section: 'Interfaces & Network', objectSection: 'interface_topology' },
  ]
  const schedulesGroup = sections.find((item) => item.label === 'Objects')?.subsections.find((s) => s.key === 'schedules')
  overviewMetrics.push({ label: 'Schedules', value: schedulesGroup ? schedulesGroup.count : null, section: 'Objects', objectSection: 'schedules' })
  const natGroup = sections.find((item) => item.label === 'Policies & NAT')?.subsections.find((s) => s.key === 'nat')
  overviewMetrics.push({ label: 'NAT', value: natGroup ? natGroup.count : null, section: 'Policies & NAT', objectSection: 'nat' })
  const routesGroup = sections.find((item) => item.label === 'Interfaces & Network')?.subsections.find((s) => s.key === 'routes')
  overviewMetrics.push({ label: 'Routes', value: routesGroup ? routesGroup.count : null, section: 'Interfaces & Network', objectSection: 'routes' })
  const vpnGroup = sections.find((item) => item.label === 'VPN')
  overviewMetrics.push({ label: 'VPN', value: reportSectionRowCount(vpnGroup, data.vendor), section: 'VPN' })
  const unresolved = sections.find(item => item.label === 'Diagnostics & Coverage')?.subsections.find(item => item.key === 'unresolved_references')?.count
    ?? data.deferred_sections?.unresolved_references ?? (Array.isArray(sectionsData.unresolved_references) ? sectionsData.unresolved_references.length : null)
  const unsupportedCount = summary.unsupported_count != null || summary.source_only_count != null
    ? Number(summary.unsupported_count ?? summary.source_only_count ?? 0)
    : null
  if (sectionsData.unresolved_references) {
    overviewMetrics.push({ label: 'Unresolved Refs', value: unresolved, section: 'Diagnostics & Coverage', objectSection: sectionsData._diagnostic_references_in_findings ? 'config_warnings' : 'unresolved_references', tone: unresolved ? 'warning' : undefined })
  } else if (unsupportedCount !== null) {
    overviewMetrics.push({ label: 'Unsupported', value: unsupportedCount, section: 'Diagnostics & Coverage', objectSection: 'extraction_coverage' })
  } else {
    overviewMetrics.push({ label: 'Unresolved Refs', value: null })
  }

  const isFmcBackup = data.source_evidence?.format === 'fmc-backup-session-v1'
  if (isFmcBackup) {
    for (const item of overviewMetrics) {
      if (item.value === 0 && item.label !== 'Unresolved Refs') item.value = null
    }
  }

  function propertyItems(items: SystemOverviewItem[]) {
    return items.map(item => ({
      label: item.label,
      value: <>
        <span className={item.value == null ? 'fw-overview-missing' : /(?:\bIP\b|DNS|Serial Number|Gateway|IPv6)/i.test(item.label) ? 'fw-overview-technical' : undefined}>
          {item.value ?? (['Internet Connectivity', 'Storage Evidence', 'Configured routing'].includes(item.label) && supportsAssessment ? (overviewLoading ? 'Checking…' : overviewError ? 'Unavailable' : 'Not assessed') : item.missing ?? 'Not reported')}
        </span>
        {item.detail && <span className="fw-overview-detail">{item.detail}</span>}
      </>,
    }))
  }

  function renderOverviewMetric(item: OverviewMetric) {
    const className = `ui-kv-item fw-summary-tile${item.tone ? ` is-${item.tone}` : ''}${item.section ? '' : ' is-static'}`
    const content = (
      <>
        <span className="fw-summary-tile-top">
          <span className="fw-summary-tile-label">{item.label}</span>
          {item.section && <span className="fw-summary-tile-arrow" aria-hidden="true">›</span>}
        </span>
        <strong className={`fw-summary-tile-value${item.value === null ? ' is-muted' : ''}`}>
          {item.value === null ? (isFmcBackup ? 'Unknown' : '—') : item.value.toLocaleString()}
        </strong>
      </>
    )
    if (item.section) {
      return (
        <button
          key={item.label}
          type="button"
          className={className}
          onClick={() => { changeSection(item.section!); if (item.objectSection) setSourceSection(item.objectSection, item.section) }}
        >
          {content}
        </button>
      )
    }
    return <div key={item.label} className={className}>{content}</div>
  }

  return (
    <div key="Overview" className="fw-panel-enter fw-overview-flat">
      <TabBar
        ariaLabel="Overview subsections"
        activeId={overviewTab}
        onChange={(id) => setOverviewTab(id as 'summary' | 'packet_trace' | 'config_diff' | 'related_cves')}
        tabs={[
          { id: 'summary', label: 'Summary' },
          ...(supportsDiagnosticTools ? [{ id: 'packet_trace', label: 'Trace Packet' }] : []),
          ...(supportsDiagnosticTools || supportsJuniperConfigDiff ? [{ id: 'config_diff', label: 'Compare Config' }] : []),
          { id: 'related_cves', label: 'Related CVEs' },
        ]}
      />
      {overviewTab === 'related_cves' ? (
        <Suspense fallback={<LoadingState label="Loading CVE advisories…" />}>
          <RelatedCvesPanel
            key={data.vendor ?? 'unknown'}
            data={data}
            activeLifecycle={activeLifecycle}
          />
        </Suspense>
      ) : supportsDiagnosticTools && data.source_evidence && overviewTab === 'packet_trace' ? (
        <Suspense fallback={<LoadingState label="Loading packet trace…" />}>
          <PacketTracePanel
            vendor={data.vendor ?? ''}
            sourceEvidence={data.source_evidence}
            sections={sectionsData}
          />
        </Suspense>
      ) : (supportsDiagnosticTools || supportsJuniperConfigDiff) && data.source_evidence && overviewTab === 'config_diff' ? (
        <Suspense fallback={<LoadingState label="Loading comparison…" />}>
          <ConfigDiffPanel
            key={data.evidence_id ?? data.source_digest ?? String(data.source_evidence.source_name)}
            vendor={data.vendor ?? ''}
            sourceEvidence={data.source_evidence}
            currentFilename={String(data.source_evidence.source_name || data.acquisition || 'Loaded source')}
          />
        </Suspense>
      ) : <div className="fw-overview-content">
        {data.collection != null && (
          <div className="fw-overview-top-bar">
            <div className="fw-overview-meta">
              <div className="report-count-note">
                <p>Collection: {String(asRecord(data.collection).status ?? 'Unknown')} · Method: {String(asRecord(data.collection).method ?? 'Not reported')}</p>
                {Array.isArray(asRecord(data.collection).warnings) && <ul>{(asRecord(data.collection).warnings as unknown[]).map((warning, index) => <li key={index}>{String(safeValue(warning))}</li>)}</ul>}
              </div>
            </div>
          </div>
        )}

        <section className="fw-overview-device" aria-label="Appliance overview">
          <div className="fw-hero-heading">
            <h2 className="fw-hero-title">{heroInfo.title}</h2>
            <div className="fw-hero-sub">
              {heroInfo.subtitle === vendorDisplayName ? vendorDisplayName : `${vendorDisplayName} · ${heroInfo.subtitle}`}
              {scopeList ? ` · Scopes: ${scopeList}` : ''}
            </div>
          </div>
        </section>

        <section aria-label="Configuration assessment status" className="ui-kv-grid ui-kv-grid-bordered fw-overview-status">
          <button type="button" className="ui-kv-item fw-summary-tile" disabled={!supportsAssessment && !exposure}
            onClick={() => document.getElementById('overview-public-exposure')?.scrollIntoView({ block: 'nearest' })}>
            <span className="fw-summary-tile-label">Management exposure</span>
            <strong className={`fw-assessment-value${exposure?.some(item => item.severity === 'critical') ? ' is-danger' : exposure?.length ? ' is-warning' : ''}`}>
              {exposureUnknown ? 'Not reported' : exposure !== null ? exposure.length.toLocaleString() : overviewLoading ? 'Checking…' : overviewError ? 'Unavailable' : 'Not assessed'}
            </strong>
          </button>
          <button type="button" className="ui-kv-item fw-summary-tile" disabled={!supportsAssessment}
            onClick={() => changeSection('Security Audit')}>
            <span className="fw-summary-tile-label">Audit findings (High / Medium)</span>
            <strong className={`fw-assessment-value${auditData?.quick_audit.high_count ? ' is-danger' : auditFindings ? ' is-warning' : ''}`}>
              {auditFindings !== null ? auditFindings.toLocaleString() : auditError ? 'Unavailable' : 'Not run'}
            </strong>
            {auditData && (auditData.certificate_summary.expired > 0 || auditData.certificate_summary.expiring_soon > 0) &&
              <span className="fw-overview-detail">{auditData.certificate_summary.expired} expired · {auditData.certificate_summary.expiring_soon} expiring certificates</span>}
          </button>
          <button type="button" className="ui-kv-item fw-summary-tile"
            onClick={() => { changeSection('Diagnostics & Coverage'); setSourceSection('config_warnings', 'Diagnostics & Coverage') }}>
            <span className="fw-summary-tile-label">Config warnings / errors</span>
            <strong className={`fw-assessment-value${errorCount ? ' is-danger' : warningTotal ? ' is-warning' : ''}`}>{warningTotal.toLocaleString()}</strong>
          </button>
        </section>

        <div className="fw-overview-assessment-grid">
        <section className="fw-overview-panel" aria-labelledby="system-overview-title">
          <h3 className="fw-overview-panel-title" id="system-overview-title">System &amp; Network</h3>
          <PropertyTable columns="single" className="fw-overview-properties" items={propertyItems(displaySystemItems)} />
        </section>

        <div className="fw-overview-supporting">
        {haInfo && (
          <section className="fw-overview-panel" aria-labelledby="ha-overview-title">
            <div className="fw-overview-panel-head fw-overview-inline-heading">
              <h3 className="fw-overview-panel-title" id="ha-overview-title">High Availability</h3>
              {haInfo.enabled && <span className="inventory-tone-muted">{haInfo.badgeText}</span>}
            </div>
              <PropertyTable columns="single" className="fw-overview-properties" items={[
                ...(haInfo.enabled && !haInfo.items.some(item => item.label === 'Mode') ? [{ label: 'Cluster', value: haInfo.title }] : []),
                ...(haInfo.enabled && !haInfo.items.some(item => item.label === 'Group Name' || item.label === 'Group ID') && haInfo.subtitle
                  ? [{ label: 'Group', value: haInfo.subtitle.replace(/^Group(?: ID)?:\s*/, '') }] : []),
                ...haInfo.items.map(item => ({
                  label: item.label,
                  value: <>{item.value ?? item.missing ?? 'Not reported'}{item.detail && <span className="fw-overview-detail">{item.detail}</span>}</>,
                  mono: /(?:\bIP\b|Heartbeat Interfaces|HA1 Interface)/i.test(item.label),
                })),
              ]} />

          </section>
        )}

        {activeLifecycle && <LifecycleCard lifecycle={activeLifecycle} onLifecycleResolved={onLifecycleResolved} overview />}
        {connectivityItems.length > 0 && (
          <section className="fw-overview-panel" aria-labelledby="connectivity-overview-title">
            <h3 className="fw-overview-panel-title" id="connectivity-overview-title">Configured Internet Routing</h3>
            <PropertyTable columns="single" className="fw-overview-properties" items={propertyItems(connectivityItems.map(item => ({ ...item, label: 'Configured routing', value: item.value ?? (supportsAssessment && overviewLoading ? 'Checking…' : supportsAssessment && overviewError ? 'Unavailable' : null) })))} />
            <p className="fw-overview-detail">Configuration-based assessment; live reachability is not verified.</p>
          </section>
        )}
        </div>
        </div>

        <PublicExposureCard
          vendor={data.vendor ?? ''}
          sourceEvidence={data.source_evidence}
          exposure={exposure}
          loading={overviewLoading}
          error={overviewError}
          onRetry={onRetryOverview}
          exposureCoverage={assessment?.exposure_coverage}
          liveDeviceAccess={liveDeviceAccess && data.vendor !== 'cisco_ftd'}
          exposureWarnings={exposureWarnings}
          onInspectValidation={() => { changeSection('Diagnostics & Coverage'); setSourceSection('config_warnings', 'Diagnostics & Coverage') }}
        />

        <section className="fw-overview-panel fw-overview-summary-panel" aria-labelledby="configuration-summary-title">
          <div className="fw-overview-panel-head">
            <h3 className="fw-overview-panel-title" id="configuration-summary-title">Configuration summary</h3>
            {unsupportedCount !== null && sectionsData.unresolved_references != null && (
              <span className="fw-summary-meta-text">
                Unsupported / source-only: {unsupportedCount.toLocaleString()}
              </span>
            )}
          </div>
          <div className="ui-kv-grid ui-kv-grid-bordered fw-summary-strip" role="region" aria-labelledby="configuration-summary-title">
            {overviewMetrics.map(renderOverviewMetric)}
          </div>
        </section>
      </div>}
    </div>
  )
}

;(OverviewSection as { __reportExpandable?: boolean }).__reportExpandable = true
