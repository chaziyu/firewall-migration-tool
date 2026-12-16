import { lazy, Suspense } from 'react'
import type { LifecycleCardData, SecurityAuditResponse, SourcePreviewData } from '../../source/types'
import { LifecycleCard } from '../LifecycleCard'
import { PublicExposureCard } from './PublicExposureCard'
import { reportCounts } from '../presentation/columns'
import { reportSectionRowCount } from '../presentation/sectionGrouping'
import { applianceHeroInfo, extendedSystemOverviewItems, haOverviewInfo } from '../presentation/systemOverview'
import { asRecord, safeValue, type ReportRow } from '../reportFormatting'
import { ScrollableStrip } from '../../../components/common/ScrollableStrip'
import { tabKeyboard } from '../../../components/common/tabKeyboard'
import { LoadingState } from '../../../components/common/LoadingState'
import { VENDOR_DISPLAY_NAMES, type Finding, type OverviewMetric } from '../types'

const PacketTracePanel = lazy(() =>
  import('../PacketTracePanel').then((module) => ({ default: module.PacketTracePanel })),
)
const ConfigDiffPanel = lazy(() =>
  import('../ConfigDiffPanel').then((module) => ({ default: module.ConfigDiffPanel })),
)

interface OverviewSectionProps {
  data: SourcePreviewData
  sectionsData: ReportRow
  sections: ReturnType<typeof import('../presentation/sectionGrouping').reportSections>
  overviewTab: 'summary' | 'packet_trace' | 'config_diff'
  setOverviewTab: (tab: 'summary' | 'packet_trace' | 'config_diff') => void
  supportsDiagnosticTools: boolean
  supportsJuniperConfigDiff: boolean
  auditData: SecurityAuditResponse | null
  activeLifecycle: LifecycleCardData | null
  onLifecycleResolved: (lifecycle: LifecycleCardData) => void
  liveDeviceAccess: boolean
  exposureWarnings: Finding[]
  errorCount: number
  warningCount: number
  changeSection: (section: string) => void
  setSourceSection: (subsection: string, section?: string) => void
}

const HERO_DUPLICATE_LABELS = new Set(['Hostname', 'Model', 'Firmware Version', 'Software Version', 'Timezone'])

export function OverviewSection({
  data,
  sectionsData,
  sections,
  overviewTab,
  setOverviewTab,
  supportsDiagnosticTools,
  supportsJuniperConfigDiff,
  auditData,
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
  const systemItems = extendedSystemOverviewItems(data, auditData, activeLifecycle)
  const filteredSystemItems = systemItems.filter((item) => !HERO_DUPLICATE_LABELS.has(item.label))
  const displaySystemItems = filteredSystemItems.length > 0 ? filteredSystemItems : systemItems
  const scopeList = Array.isArray(summary.scopes) && summary.scopes.length > 0 ? summary.scopes.join(', ') : null
  const haInfo = haOverviewInfo(data)
  const heroInfo = applianceHeroInfo(data, vendorDisplayName, activeLifecycle, auditData)

  const overviewMetrics: OverviewMetric[] = [
    { label: 'Policies', value: counts.policies, section: 'Policies & NAT', objectSection: 'policies' },
    { label: 'Objects', value: counts.objects, section: 'Objects', objectSection: 'addresses' },
    { label: 'Interfaces', value: counts.interfaces, section: 'Interfaces & Network', objectSection: 'interface_topology' },
  ]
  const schedulesGroup = sections.find((item) => item.label === 'Objects')?.subsections.find((s) => s.key === 'schedules')
  overviewMetrics.push({ label: 'Schedules', value: schedulesGroup ? schedulesGroup.rows.length : null, section: 'Objects', objectSection: 'schedules' })
  const natGroup = sections.find((item) => item.label === 'Policies & NAT')?.subsections.find((s) => s.key === 'nat')
  overviewMetrics.push({ label: 'NAT', value: natGroup ? natGroup.rows.length : null, section: 'Policies & NAT', objectSection: 'nat' })
  const routesGroup = sections.find((item) => item.label === 'Interfaces & Network')?.subsections.find((s) => s.key === 'routes')
  overviewMetrics.push({ label: 'Routes', value: routesGroup ? routesGroup.rows.length : null, section: 'Interfaces & Network', objectSection: 'routes' })
  const vpnGroup = sections.find((item) => item.label === 'VPN')
  overviewMetrics.push({ label: 'VPN', value: reportSectionRowCount(vpnGroup), section: 'VPN' })
  const unresolved = data.deferred_sections?.unresolved_references
    ?? (Array.isArray(sectionsData.unresolved_references) ? sectionsData.unresolved_references.length : null)
  const unsupportedCount = summary.unsupported_count != null || summary.source_only_count != null
    ? Number(summary.unsupported_count ?? summary.source_only_count ?? 0)
    : null
  if (sectionsData.unresolved_references) {
    overviewMetrics.push({ label: 'Unresolved Refs', value: unresolved, section: 'Diagnostics & Coverage', objectSection: 'unresolved_references', tone: unresolved ? 'warning' : undefined })
  } else if (unsupportedCount !== null) {
    overviewMetrics.push({ label: 'Unsupported', value: unsupportedCount, section: 'Diagnostics & Coverage', objectSection: 'extraction_coverage' })
  } else {
    overviewMetrics.push({ label: 'Unresolved Refs', value: null })
  }

  function renderOverviewMetric(item: OverviewMetric) {
    const className = `fw-summary-tile${item.tone ? ` is-${item.tone}` : ''}${item.section ? '' : ' is-static'}`
    const content = (
      <>
        <span className="fw-summary-tile-top">
          <span className="fw-summary-tile-label">{item.label}</span>
          {item.section && <span className="fw-summary-tile-arrow" aria-hidden="true">›</span>}
        </span>
        <strong className={`fw-summary-tile-value${item.value === null ? ' is-muted' : ''}`}>
          {item.value === null ? '—' : item.value.toLocaleString()}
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
      {(supportsDiagnosticTools || supportsJuniperConfigDiff) && (
        <ScrollableStrip activeKey={overviewTab} className="report-object-tabs fw-tablist" role="tablist" aria-label="Overview subsections" onKeyDown={tabKeyboard}>
          <button
            type="button"
            role="tab"
            aria-selected={overviewTab === 'summary'} tabIndex={overviewTab === 'summary' ? 0 : -1}
            className={`fw-tab-btn${overviewTab === 'summary' ? ' active' : ''}`}
            onClick={() => setOverviewTab('summary')}
          >
            Summary
          </button>
          {supportsDiagnosticTools && <button
            type="button"
            role="tab"
            aria-selected={overviewTab === 'packet_trace'} tabIndex={overviewTab === 'packet_trace' ? 0 : -1}
            className={`fw-tab-btn${overviewTab === 'packet_trace' ? ' active' : ''}`}
            onClick={() => setOverviewTab('packet_trace')}
          >
            Trace Packet
          </button>}
          <button
            type="button"
            role="tab"
            aria-selected={overviewTab === 'config_diff'} tabIndex={overviewTab === 'config_diff' ? 0 : -1}
            className={`fw-tab-btn${overviewTab === 'config_diff' ? ' active' : ''}`}
            onClick={() => setOverviewTab('config_diff')}
          >
            Config Diff
          </button>
        </ScrollableStrip>
      )}
      {supportsDiagnosticTools && data.source_evidence && overviewTab === 'packet_trace' ? (
        <Suspense fallback={<LoadingState label="Loading packet trace…" />}>
          <PacketTracePanel
            vendor={data.vendor ?? ''}
            sourceEvidence={data.source_evidence}
            sections={sectionsData}
          />
        </Suspense>
      ) : (supportsDiagnosticTools || supportsJuniperConfigDiff) && data.source_evidence && overviewTab === 'config_diff' ? (
        <Suspense fallback={<LoadingState label="Loading configuration diff…" />}>
          <ConfigDiffPanel
            vendor={data.vendor ?? ''}
            sourceEvidence={data.source_evidence}
            currentFilename={String(data.source_evidence.source_name || data.acquisition || 'Loaded source')}
          />
        </Suspense>
      ) : <>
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

        <section className="fw-card fw-card-flex fw-hero-card" aria-label="Appliance overview">
          <div className="fw-hero-heading">
            <div className="fw-hero-eyebrow">{heroInfo.eyebrow}</div>
            <div className="fw-hero-title fw-mono">{heroInfo.title}</div>
            {(heroInfo.subtitle || scopeList) && (
              <div className="fw-hero-sub">
                {heroInfo.subtitle}
                {scopeList ? `${heroInfo.subtitle ? ' · ' : ''}Scopes: ${scopeList}` : ''}
              </div>
            )}
          </div>
          {(heroInfo.badges.length > 0 || errorCount > 0 || warningCount > 0) && (
            <div className="fw-hero-badges">
              {heroInfo.badges.map((badge, idx) => (
                badge.targetSection ? (
                  <button
                    key={`${badge.text}-${idx}`}
                    type="button"
                    id={badge.id}
                    className={`fw-badge fw-badge-${badge.variant} fw-badge-link`}
                    onClick={() => changeSection(badge.targetSection!)}
                  >
                    {badge.text}
                  </button>
                ) : (
                  <span key={`${badge.text}-${idx}`} id={badge.id} className={`fw-badge fw-badge-${badge.variant}`}>
                    {badge.text}
                  </span>
                )
              ))}
              {(errorCount > 0 || warningCount > 0) && (
                <button
                  type="button"
                  className={`fw-badge fw-badge-${errorCount > 0 ? 'deny' : 'warn'} fw-badge-link`}
                  onClick={() => { changeSection('Diagnostics & Coverage'); setSourceSection('config_warnings', 'Diagnostics & Coverage') }}
                >
                  Config Warnings: {(errorCount + warningCount).toLocaleString()}
                </button>
              )}
            </div>
          )}
        </section>

        <div className={`fw-overview-bento${!activeLifecycle ? ' fw-overview-bento-single' : ''}`}>
          <div className="fw-overview-main">
            <section className="fw-card fw-overview-panel" aria-labelledby="system-overview-title">
              <div className="fw-overview-panel-head">
                <h3 className="fw-overview-panel-title" id="system-overview-title">System &amp; Network</h3>
              </div>
              <dl className="fw-spec-list" aria-labelledby="system-overview-title">
                {displaySystemItems.map((item) => (
                  <div key={item.label} className="fw-spec-row">
                    <dt className="fw-spec-label">{item.label}</dt>
                    <dd className="fw-spec-val-wrap">
                      <span className={item.value == null ? 'fw-spec-val system-overview-missing' : 'fw-spec-val'}>
                        {item.value ?? '—'}
                      </span>
                      {item.detail && <span className="fw-spec-detail">{item.detail}</span>}
                    </dd>
                  </div>
                ))}
              </dl>
            </section>

            {haInfo && (
              haInfo.enabled ? (
                <section className="fw-card fw-overview-panel fw-ha-panel" aria-labelledby="ha-overview-title">
                  <div className="fw-overview-panel-head">
                    <h3 className="fw-overview-panel-title" id="ha-overview-title">High Availability</h3>
                    <span className={`fw-badge fw-badge-${haInfo.badgeVariant}`}>{haInfo.badgeText}</span>
                  </div>
                  <div className="fw-ha-summary">
                    <div className="fw-ha-title">{haInfo.title}</div>
                    <div className="fw-ha-sub">{haInfo.subtitle}</div>
                  </div>
                  {haInfo.items.length > 0 && (
                    <dl className="fw-spec-list fw-spec-list-compact" aria-label="High Availability details">
                      {haInfo.items.map((item) => (
                        <div key={item.label} className="fw-spec-row">
                          <dt className="fw-spec-label">{item.label}</dt>
                          <dd className="fw-spec-val-wrap">
                            <span className="fw-spec-val">{item.value ?? '—'}</span>
                          </dd>
                        </div>
                      ))}
                    </dl>
                  )}
                </section>
              ) : (
                <section className="fw-card fw-overview-panel fw-ha-panel fw-ha-panel-compact" aria-labelledby="ha-overview-title">
                  <div className="fw-ha-compact-main">
                    <h3 className="fw-overview-panel-title" id="ha-overview-title">High Availability</h3>
                    <span className="fw-ha-compact-text">{haInfo.title}</span>
                  </div>
                  <span className={`fw-badge fw-badge-${haInfo.badgeVariant}`}>{haInfo.badgeText}</span>
                </section>
              )
            )}
          </div>

          {activeLifecycle && (
            <div className="fw-overview-aside">
              <LifecycleCard lifecycle={activeLifecycle} onLifecycleResolved={onLifecycleResolved} overview />
            </div>
          )}
        </div>

        <PublicExposureCard
          vendor={data.vendor ?? ''}
          sourceEvidence={data.source_evidence}
          audit={auditData}
          liveDeviceAccess={liveDeviceAccess}
          exposureWarnings={exposureWarnings}
          onInspectAudit={() => changeSection('Security Audit')}
          onInspectValidation={() => { changeSection('Diagnostics & Coverage'); setSourceSection('config_warnings', 'Diagnostics & Coverage') }}
        />

        <section className="fw-card fw-overview-panel fw-overview-summary-panel" aria-labelledby="configuration-summary-title">
          <div className="fw-overview-panel-head">
            <h3 className="fw-overview-panel-title" id="configuration-summary-title">Configuration summary</h3>
            {unsupportedCount !== null && sectionsData.unresolved_references != null && (
              <span className="fw-summary-meta-pill">
                Unsupported / source-only: {unsupportedCount.toLocaleString()}
              </span>
            )}
          </div>
          <div className="fw-summary-strip" role="region" aria-labelledby="configuration-summary-title">
            {overviewMetrics.map(renderOverviewMetric)}
          </div>
        </section>
      </>}
    </div>
  )
}

;(OverviewSection as { __reportExpandable?: boolean }).__reportExpandable = true
