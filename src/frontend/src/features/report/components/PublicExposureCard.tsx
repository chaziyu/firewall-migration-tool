import { useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { ExposureFinding, ExposureProbeResponse, SecurityAuditResponse } from '../../source/types'
import { probePublicExposure } from '../../source/sourceApi'
import { ErrorBanner } from '../../../components/common/ErrorBanner'
import { Button } from '../../../components/common/Button'
import { SectionHeader } from '../../../components/common/SectionHeader'

export function PublicExposureCard({
  vendor,
  sourceEvidence,
  audit,
  exposure: assessmentExposure,
  exposureCoverage,
  loading = false,
  error = null,
  onRetry,
  liveDeviceAccess = false,
  exposureWarnings = [],
  onInspectValidation,
}: {
  vendor: string
  sourceEvidence?: SourceEvidence | null
  audit?: Pick<SecurityAuditResponse, 'exposure'> | null
  exposure?: ExposureFinding[] | null
  exposureCoverage?: 'limited' | 'unavailable'
  loading?: boolean
  error?: string | null
  onRetry?: () => void
  liveDeviceAccess?: boolean
  exposureWarnings?: Record<string, unknown>[]
  onInspectValidation?: () => void
  onInspectAudit?: () => void
}) {
  const [probeState, setProbeState] = useState<{
    vendor: string
    sourceEvidence: SourceEvidence
    result: ExposureProbeResponse | null
    error: string | null
  } | null>(null)
  const [probeLoading, setProbeLoading] = useState(false)

  const matchingProbeState =
    probeState && sourceEvidence && probeState.vendor === vendor && probeState.sourceEvidence === sourceEvidence
      ? probeState
      : null
  const probeResult = matchingProbeState?.result ?? null
  const probeError = matchingProbeState?.error ?? null

  async function handleProbe() {
    if (!sourceEvidence) return
    setProbeLoading(true)
    setProbeState({ vendor, sourceEvidence, result: null, error: null })
    try {
      const res = await probePublicExposure(vendor, sourceEvidence)
      setProbeState({ vendor, sourceEvidence, result: res, error: null })
    } catch (err) {
      setProbeState({
        vendor,
        sourceEvidence,
        result: null,
        error: err instanceof Error ? err.message : 'Reachability probe failed',
      })
    } finally {
      setProbeLoading(false)
    }
  }

  const exposure = assessmentExposure ?? audit?.exposure ?? null
  const supported = Boolean(sourceEvidence && ['fortigate', 'palo_alto', 'cisco_asa', 'juniper_srx', 'cisco_ftd'].includes(vendor))
  if (exposure === null) {
    if (!supported && !exposureWarnings.length) return null
    const names = exposureWarnings.map((row) => String(row.object_name ?? '')).filter(Boolean).join(', ')
    return (
      <section id="overview-public-exposure" className="fw-card fw-overview-exposure" aria-label="Public management exposure">
        <h3 className="fw-overview-panel-title">Public Management Exposure</h3>
        {loading ? <p className="fw-overview-detail" role="status">Checking configuration exposure…</p>
          : error ? <div className="fw-overview-assessment-error">
              <ErrorBanner message={`Exposure assessment unavailable: ${error}`} />
              {onRetry && <button type="button" className="secondary-button button-compact" onClick={onRetry}>Retry assessment</button>}
            </div>
          : <p className="fw-overview-detail">Full exposure assessment has not been completed.</p>}
        {exposureWarnings.length > 0 && <div className="report-exposure-warning" role="status">
          <div><strong>Preliminary configuration warnings ({exposureWarnings.length})</strong>
            <p>{names} — management access is configured on a WAN or public-facing interface. These are not complete exposure findings.</p></div>
          {onInspectValidation && <button type="button" className="secondary-button" onClick={onInspectValidation}>Inspect Config Findings</button>}
        </div>}
      </section>
    )
  }

  if (exposureCoverage === 'unavailable') {
    return <section id="overview-public-exposure" className="fw-card fw-overview-exposure" aria-label="Public management exposure">
      <h3 className="fw-overview-panel-title">Public Management Exposure</h3>
      <p className="fw-overview-detail">Management access or interface address evidence not reported.</p>
    </section>
  }
  const hasProbeTargets = exposure.some((item) => (item.targets?.length ?? 0) > 0)
  const isCompactClear = !exposure.length && !probeError && !probeResult

  if (isCompactClear) {
    return (
      <section
        id="overview-public-exposure"
        className="fw-card fw-overview-exposure fw-overview-status-strip"
        aria-label="Public management exposure"
      >
        <div className="fw-ha-compact-main">
          <h3 className="fw-overview-panel-title">
            Public Management Exposure (0)
          </h3>
          <p className="audit-ok">{exposureCoverage === 'limited' ? 'No potential public management exposure identified in the available interface and access settings.' : 'No potential public GUI or CLI management exposure detected in the modeled configuration. Internet reachability is not verified.'}</p>
        </div>
      </section>
    )
  }

  return (
    <section id="overview-public-exposure" className="fw-card fw-overview-exposure" aria-label="Public management exposure">
      <SectionHeader
        title={`Public Management Exposure (${exposure.length})`}
        actions={hasProbeTargets && liveDeviceAccess && sourceEvidence ? (
          <Button
            type="button"
            variant="secondary"
            size="compact"
            title="Test management-port reachability from this host"
            disabled={probeLoading}
            onClick={() => void handleProbe()}
          >
            {probeLoading ? 'Testing…' : 'Test Reachability'}
          </Button>
        ) : undefined}
      />
      {hasProbeTargets && !liveDeviceAccess && (
        <p className="fw-overview-detail">Live management-port reachability probe is available in local/desktop mode only.</p>
      )}
      {exposure.length > 0 && (
        <p className="fw-overview-detail">Configuration findings alone do not confirm Internet reachability.</p>
      )}
      {probeError && <ErrorBanner message={probeError} />}
      {!exposure.length ? (
        <p className="audit-ok">{exposureCoverage === 'limited' ? 'No potential public management exposure identified in the available interface and access settings.' : 'No potential public GUI or CLI management exposure detected in the modeled configuration. Internet reachability is not verified.'}</p>
      ) : (
        <div className="report-table-wrap">
          <table className="report-table report-static-table">
            <thead>
              <tr><th scope="col">Severity</th><th scope="col">Interface</th><th scope="col">IP</th><th scope="col">Management Services</th><th scope="col">Restrictions &amp; Notes</th></tr>
            </thead>
            <tbody>
              {exposure.map((item, idx) => (
                <tr key={`${item.interface}-${item.ip}-${idx}`}>
                  <td className="fw-cell-nowrap">
                    <span className={`inventory-tone-${item.severity === 'critical' ? 'deny' : 'warn'}`}>
                      {item.severity === 'critical' ? 'Critical' : 'Warning'}
                    </span>
                  </td>
                  <td className="fw-cell-mono">{item.interface}</td>
                  <td className="fw-cell-mono fw-cell-nowrap">{item.ip}</td>
                  <td>{(item.display_protocols ?? item.protocols).join(', ')}</td>
                  <td className="audit-cell-details">{item.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {probeResult && (
        <div className="audit-probe-results">
          <p className="preview-status" role="status">
            Live probe completed: {probeResult.open_count} of {probeResult.total} tested port(s) accepted TCP connections from this host. This does not establish Internet reachability or identify the responding device.
          </p>
          {probeResult.results.length > 0 && (
            <div className="report-table-wrap">
              <table className="report-table report-static-table">
                <thead>
                  <tr><th scope="col">Interface</th><th scope="col">Public IP</th><th scope="col">Protocol / Port</th><th scope="col">Config Severity</th><th scope="col">Live Reachability</th></tr>
                </thead>
                <tbody>
                  {probeResult.results.map((row, idx) => (
                    <tr key={`${row.interface}-${row.ip}-${row.port}-${idx}`}>
                      <td className="fw-cell-mono">{row.interface}</td>
                      <td className="fw-cell-mono fw-cell-nowrap">{row.ip}</td>
                      <td className="fw-cell-nowrap">{row.protocol} ({row.port})</td>
                      <td>{row.config_severity}</td>
                      <td>
                        <span className={`inventory-tone-${row.status === 'open' ? 'deny' : row.status === 'refused' ? 'muted' : 'warn'}`}>
                          {row.detail}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </section>
  )
}
