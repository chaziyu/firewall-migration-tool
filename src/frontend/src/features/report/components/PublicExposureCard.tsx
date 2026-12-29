import { useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { ExposureFinding, ExposureProbeResponse, ExposureProbeResult, SecurityAuditResponse } from '../../source/types'
import { probePublicExposure } from '../../source/sourceApi'
import { ErrorBanner } from '../../../components/common/ErrorBanner'
import { Button } from '../../../components/common/Button'
import { SectionHeader } from '../../../components/common/SectionHeader'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'

const exposureColumns: DataTableColumn<ExposureFinding>[] = [
  {
    key: 'severity', label: 'Severity', widthPx: 100, singleLine: true,
    cellText: row => row.severity === 'critical' ? 'Critical' : 'Warning',
    renderCell: (row, _index, text) => <span className={`inventory-tone-${row.severity === 'critical' ? 'deny' : 'warn'}`}>{text}</span>,
  },
  { key: 'interface', label: 'Interface', widthPx: 180, mono: true },
  { key: 'ip', label: 'IP', widthPx: 170, mono: true, singleLine: true },
  { key: 'protocols', label: 'Management Services', widthPx: 195, cellText: row => (row.display_protocols ?? row.protocols).join(', ') },
  { key: 'note', label: 'Restrictions & Notes', widthPx: 480 },
]

const probeColumns: DataTableColumn<ExposureProbeResult>[] = [
  { key: 'interface', label: 'Interface', widthPx: 180, mono: true },
  { key: 'ip', label: 'Public IP', widthPx: 170, mono: true, singleLine: true },
  { key: 'protocol', label: 'Protocol / Port', widthPx: 170, singleLine: true, cellText: row => `${row.protocol} (${row.port})` },
  { key: 'config_severity', label: 'Config Severity', widthPx: 150, singleLine: true },
  {
    key: 'detail', label: 'Live Reachability', widthPx: 420,
    renderCell: (row, _index, text) => <span className={`inventory-tone-${row.status === 'open' ? 'deny' : row.status === 'refused' ? 'muted' : 'warn'}`}>{text}</span>,
  },
]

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
      {exposureCoverage === 'limited' && <p className="fw-overview-detail">Assessment covers available archived interface and access settings.</p>}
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
        <DataTable
          rows={exposure}
          columns={exposureColumns}
          rowKey={(row, index) => `${row.interface}-${row.ip}-${index}`}
          layout="flow"
          resizable
          resetKey={sourceEvidence}
          ariaLabel="Public management exposure findings"
        />
      )}
      {probeResult && (
        <div className="audit-probe-results">
          <p className="preview-status" role="status">
            Live probe completed: {probeResult.open_count} of {probeResult.total} tested port(s) accepted TCP connections from this host. This does not establish Internet reachability or identify the responding device.
          </p>
          {probeResult.results.length > 0 && (
            <DataTable
              rows={probeResult.results}
              columns={probeColumns}
              rowKey={(row, index) => `${row.interface}-${row.ip}-${row.port}-${index}`}
              layout="flow"
              resizable
              resetKey={probeResult}
              ariaLabel="Live reachability results"
            />
          )}
        </div>
      )}
    </section>
  )
}
