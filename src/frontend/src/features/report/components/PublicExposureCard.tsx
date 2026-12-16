import { useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { ExposureProbeResponse, SecurityAuditResponse } from '../../source/types'
import { probePublicExposure } from '../../source/sourceApi'
import { ErrorBanner } from '../../../components/common/ErrorBanner'

export function PublicExposureCard({
  vendor,
  sourceEvidence,
  audit,
  liveDeviceAccess = false,
  exposureWarnings = [],
  onInspectValidation,
  onInspectAudit,
}: {
  vendor: string
  sourceEvidence?: SourceEvidence | null
  audit?: SecurityAuditResponse | null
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

  const canInspectAudit = Boolean(onInspectAudit && sourceEvidence && ['fortigate', 'palo_alto', 'cisco_asa', 'juniper_srx'].includes(vendor))
  if (!audit) {
    if (!exposureWarnings.length) {
      if (!canInspectAudit) return null
      return (
        <section id="overview-public-exposure" className="fw-card fw-overview-exposure" aria-label="Public management and VIP exposure">
          <h3 className="fw-overview-panel-title">Public Management &amp; High-Risk VIP Exposure</h3>
          <button type="button" className="secondary-button" onClick={onInspectAudit}>Run Security Audit</button>
        </section>
      )
    }
    const names = exposureWarnings.map((row) => String(row.object_name ?? '')).filter(Boolean).join(', ')
    return (
      <section id="overview-public-exposure" className="fw-card fw-overview-exposure" aria-label="Public management exposure">
        <div className="report-exposure-warning" role="status">
          <div>
            <strong>Public management exposure ({exposureWarnings.length})</strong>
            <p>{names} — HTTP/HTTPS/SSH/Telnet management access is enabled on a WAN or public-facing interface.</p>
          </div>
          {canInspectAudit && <button type="button" className="secondary-button" onClick={onInspectAudit}>Run Security Audit</button>}
          {onInspectValidation && (
            <button type="button" className="secondary-button" onClick={onInspectValidation}>
              Inspect Config Warnings →
            </button>
          )}
        </div>
      </section>
    )
  }

  const hasProbeTargets = audit.exposure.some((item) => (item.targets?.length ?? 0) > 0)
  const isCompactClear = !audit.exposure.length && !probeError && !probeResult

  if (isCompactClear) {
    return (
      <section
        id="overview-public-exposure"
        className="fw-card fw-overview-exposure fw-overview-status-strip"
        aria-label="Public management and VIP exposure"
      >
        <div className="fw-ha-compact-main">
          <h3 className="fw-overview-panel-title">
            Public Management &amp; High-Risk VIP Exposure (0)
          </h3>
          <p className="audit-ok">No active interfaces with public IPs exposing HTTP/HTTPS/SSH or high-risk public VIPs detected.</p>
        </div>
      </section>
    )
  }

  return (
    <section id="overview-public-exposure" className="fw-card fw-overview-exposure" aria-label="Public management and VIP exposure">
      <div className="audit-section-header">
        <h3 className="fw-overview-panel-title">
          Public Management &amp; High-Risk VIP Exposure ({audit.exposure.length})
        </h3>
        {hasProbeTargets && liveDeviceAccess && sourceEvidence && (
          <button
            type="button"
            className="secondary-button button-compact"
            disabled={probeLoading}
            onClick={() => void handleProbe()}
          >
            {probeLoading ? 'Probing Targets…' : 'Verify Live Reachability (Local)'}
          </button>
        )}
        {hasProbeTargets && !liveDeviceAccess && (
          <span className="audit-card-sub">Live TCP/TLS/SSH reachability probe is available in local/desktop mode only.</span>
        )}
      </div>
      {audit.exposure.length > 0 && (
        <p className="preview-status">Configuration findings alone do not confirm Internet reachability.</p>
      )}
      {probeError && <ErrorBanner message={probeError} />}
      {!audit.exposure.length ? (
        <p className="audit-ok">No active interfaces with public IPs exposing HTTP/HTTPS/SSH or high-risk public VIPs detected.</p>
      ) : (
        <div className="report-table-wrap">
          <table className="report-table">
            <thead>
              <tr><th scope="col">Severity</th><th scope="col">Interface / VIP</th><th scope="col">IP</th><th scope="col">Exposed Services</th><th scope="col">Restrictions &amp; Notes</th></tr>
            </thead>
            <tbody>
              {audit.exposure.map((item, idx) => (
                <tr key={`${item.interface}-${item.ip}-${idx}`}>
                  <td className="fw-cell-nowrap">
                    <span className={`fw-badge fw-badge-${item.severity === 'critical' ? 'deny' : 'warn'}`}>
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
            Live probe completed: {probeResult.open_count} of {probeResult.total} tested port(s) accepted TCP connections from this host.
          </p>
          {probeResult.results.length > 0 && (
            <div className="report-table-wrap">
              <table className="report-table">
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
                        <span className={`fw-badge fw-badge-${row.status === 'open' ? 'deny' : row.status === 'refused' ? 'muted' : 'warn'}`}>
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
