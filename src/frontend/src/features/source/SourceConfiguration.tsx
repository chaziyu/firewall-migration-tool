import { restoreWorkspace, saveWorkspace } from '../../storage/workspaceStore'
import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import type { WorkspaceTopbarActions } from '../../components/layout/PageHeader'
import type { WorkspaceMode } from '../../components/layout/Sidebar'
import { FileUpload } from './FileUpload'
import { LiveCollection, type CollectionResult } from './LiveCollection'
import { VendorSelect } from './VendorSelect'
import { SourceReport } from '../report/SourceReport'
import { QuickSearchModal } from '../report/QuickSearchModal'
import { TsfExplorer } from '../tsf/TsfExplorer'
import { deleteTsfSession, fetchTsfProgress, uploadTsfArchive } from '../tsf/tsfApi'
import type { TsfSessionInfo } from '../tsf/types'
import { downloadSourceWorkbook, loadSourceVendors, previewSource, rememberSourceDigest } from './sourceApi'
import { detectUploadKind } from './autoDetect'
import type { SourcePreviewData, SourceVendor, SourceVendorOption } from './types'
import { saveBlobWithFallback } from '../../utils/desktop'
import { ConfigChatWidget } from '../chat/ConfigChatWidget'
import { ConfigurationSanitizerPanel } from '../sanitizer/ConfigurationSanitizerPanel'
import { UNIFIED_PAIR_CATALOG } from '../migration/unifiedMigrationAdapter'
import { UnifiedMigrationWorkflow } from '../migration/UnifiedMigrationWorkflow'
import './SourceConfiguration.css'

export type WorkflowView = WorkspaceMode

export function SourceConfiguration({
  view = 'report',
  liveDeviceAccess = false,
  tsfMaxZipMb = 500,
  maxUploadMb = 500,
  onViewChange,
  onWorkspaceActionsChange,
  onSidebarSlotChange,
}: {
  view?: WorkflowView
  liveDeviceAccess?: boolean
  tsfMaxZipMb?: number
  maxUploadMb?: number
  onViewChange?: (view: WorkflowView) => void
  onWorkspaceActionsChange?: (actions: WorkspaceTopbarActions | null) => void
  onSidebarSlotChange?: (slot: { content: ReactNode; widthPx?: number | null } | null) => void
}) {
  const maxConfigUploadBytes = maxUploadMb * 1024 * 1024
  const [vendor, setVendor] = useState<SourceVendor>('')
  const [file, setFile] = useState<File | null>(null)
  const [preview, setPreview] = useState<SourcePreviewData | null>(null)
  const [tsfSession, setTsfSession] = useState<TsfSessionInfo | null>(null)
  const [tsfProgress, setTsfProgress] = useState<{ progress: number; message: string } | null>(null)
  const previewId = useMemo(
    () => preview?.source_digest || (preview?.source_evidence ? JSON.stringify(preview.source_evidence) : ''),
    [preview],
  )
  const [workspaceReady, setWorkspaceReady] = useState(false)
  const [loading, setLoading] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [exportStatus, setExportStatus] = useState('')
  const [exportError, setExportError] = useState<string | null>(null)
  const [excelProfiles, setExcelProfiles] = useState<Record<string, 'fast' | 'full'>>({})
  const excelProfile = excelProfiles[vendor] ?? 'fast'
  const setExcelProfile = useCallback(
    (profile: 'fast' | 'full') => setExcelProfiles((current) => ({ ...current, [vendor]: profile })),
    [vendor],
  )
  const [error, setError] = useState<string | null>(null)
  const [collectVendors, setCollectVendors] = useState<SourceVendorOption[] | null>(null)
  const [collectVendorsError, setCollectVendorsError] = useState<string | null>(null)
  const [collectVendorId, setCollectVendorId] = useState<SourceVendor>('')
  const [searchOpen, setSearchOpen] = useState(false)
  const [chatOpen, setChatOpen] = useState(false)
  const analysisRequest = useRef(0)
  const exportRequest = useRef(0)
  const exportController = useRef<AbortController | null>(null)
  const tsfSessionIdRef = useRef<string | null>(null)

  useEffect(() => {
    tsfSessionIdRef.current = tsfSession?.sessionId ?? null
  }, [tsfSession])

  useEffect(() => () => {
    analysisRequest.current++
    exportRequest.current++
    exportController.current?.abort()
    if (tsfSessionIdRef.current) {
      void deleteTsfSession(tsfSessionIdRef.current).catch(() => { })
    }
  }, [])

  useEffect(() => {
    let active = true
    restoreWorkspace()
      .then((saved) => {
        if (!active) return
        if (
          saved.preview
          && (
            saved.preview.vendor === 'fortigate'
            || saved.preview.vendor === 'palo_alto'
            || saved.preview.vendor === 'checkpoint'
            || saved.preview.vendor === 'cisco_asa'
            || saved.preview.vendor === 'juniper_srx'
          )
        ) {
          if (typeof rememberSourceDigest === 'function') {
            rememberSourceDigest(saved.preview.source_evidence, saved.preview.source_digest)
          }
          setPreview(saved.preview)
          setVendor(saved.preview.vendor)
        }
      })
      .catch((cause) => {
        if (active) setError(`Workspace restore failed: ${String(cause)}`)
      })
      .finally(() => {
        if (active) setWorkspaceReady(true)
      })
    return () => { active = false }
  }, [])

  useEffect(() => {
    if (workspaceReady) {
      void saveWorkspace({ preview }).catch((cause) => setError(`Workspace save failed: ${String(cause)}`))
    }
  }, [workspaceReady, preview])

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.dispatchEvent !== 'function') return
    if (tsfSession) {
      window.dispatchEvent(new CustomEvent('fw-workspace-meta', {
        detail: {
          vendorLabel: 'Palo Alto TSF',
          filename: tsfSession.filename,
          activeSection: 'TSF Explorer',
          reportSections: [{ label: 'TSF Explorer', count: tsfSession.totalFiles }],
        },
      }))
      return
    }
    if (!preview) {
      window.dispatchEvent(new CustomEvent('fw-workspace-meta', { detail: null }))
      return
    }
    if (view === 'migration') {
      const label = vendor === 'palo_alto'
        ? 'Palo Alto PAN-OS'
        : vendor === 'fortigate'
          ? 'FortiGate FortiOS'
          : vendor === 'checkpoint'
            ? 'Check Point'
            : vendor === 'cisco_asa'
              ? 'Cisco ASA'
              : vendor === 'juniper_srx'
                ? 'Juniper SRX'
                : 'Firewall'
      window.dispatchEvent(new CustomEvent('fw-workspace-meta', {
        detail: {
          vendorLabel: label,
          filename: String(preview.source_evidence?.source_name || file?.name || 'config'),
          activeSection: 'Convert Config',
          reportSections: [],
        },
      }))
    }
  }, [preview, tsfSession, view, vendor, file])

  useEffect(() => {
    if (!liveDeviceAccess || view !== 'collect' || collectVendors !== null) return
    let active = true
    loadSourceVendors()
      .then((sources) => {
        if (!active) return
        setCollectVendorsError(null)
        const supported = sources.filter((item) => item.live_collection && item.collection?.connection_fields?.length)
        setCollectVendors(supported)
        setCollectVendorId((current) => (
          supported.some((item) => item.vendor_id === current) ? current : (supported[0]?.vendor_id ?? '')
        ))
      })
      .catch((cause) => {
        if (active) setCollectVendorsError(cause instanceof Error ? cause.message : 'Could not load live collection vendors')
      })
    return () => { active = false }
  }, [liveDeviceAccess, view, collectVendors])

  const canSearch = Boolean(
    preview?.source_evidence && (vendor === 'fortigate' || vendor === 'palo_alto'),
  )

  useEffect(() => {
    if (!canSearch || typeof document === 'undefined') return
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setSearchOpen((current) => !current)
      }
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [canSearch])

  async function analyse(sourceFile = file) {
    if (!sourceFile) return
    const detected = detectUploadKind(sourceFile.name)
    if (detected === 'unknown') {
      setError(
        'Unsupported file type. Upload a FortiGate (.conf, .cfg, .txt), Palo Alto PAN-OS (.xml), Check Point (initial, .json, .txt, .cfg), Cisco ASA (.cfg, .txt, .conf), Juniper SRX (.set, .txt, .conf), or Palo Alto TSF (.zip, .tgz, .tar.gz) archive.',
      )
      return
    }

    const request = ++analysisRequest.current
    setLoading(true)
    setError(null)
    if (detected === 'tsf') {
      setTsfProgress({ progress: 0.02, message: 'Uploading TSF archive…' })
      try {
        const uploadRes = await uploadTsfArchive(sourceFile)
        if (request !== analysisRequest.current) return
        while (request === analysisRequest.current) {
          const prog = await fetchTsfProgress(uploadRes.job_id)
          if (request !== analysisRequest.current) return
          if (prog.status === 'done') {
            setTsfProgress(null)
            setTsfSession({
              sessionId: prog.session_id,
              filename: prog.filename || sourceFile.name,
              totalFiles: prog.total_files,
              skippedCount: prog.skipped_count,
            })
            break
          }
          if (prog.status === 'error') {
            throw new Error(prog.error || 'TSF extraction failed.')
          }
          setTsfProgress({
            progress: prog.progress,
            message: prog.message || 'Extracting TSF archive…',
          })
          await new Promise((resolve) => setTimeout(resolve, 400))
        }
      } catch (cause) {
        if (request !== analysisRequest.current) return
        setTsfProgress(null)
        setError(cause instanceof Error ? cause.message : 'TSF upload failed')
      } finally {
        if (request === analysisRequest.current) setLoading(false)
      }
      return
    }

    setTsfProgress(null)
    try {
      const result = await previewSource(sourceFile, 'auto')
      if (request !== analysisRequest.current) return
      const resolvedVendor = result.vendor || (
        detected === 'palo_alto' ? 'palo_alto'
          : detected === 'checkpoint' ? 'checkpoint'
            : detected === 'juniper_srx' ? 'juniper_srx'
              : detected === 'cisco_asa' ? 'cisco_asa'
                : 'fortigate'
      )
      setVendor(resolvedVendor)
      setPreview({ ...result, vendor: resolvedVendor, acquisition: 'Uploaded configuration' })
    } catch (cause) {
      if (request !== analysisRequest.current) return
      setError(cause instanceof Error ? cause.message : 'Analysis failed')
    } finally {
      if (request === analysisRequest.current) setLoading(false)
    }
  }

  function clearAnalysis() {
    exportController.current?.abort()
    exportController.current = null
    setExportStatus('')
    setExportError(null)
    setExporting(false)
    setSearchOpen(false)
    setChatOpen(false)
    exportRequest.current++
    analysisRequest.current++
    if (tsfSessionIdRef.current) {
      const sid = tsfSessionIdRef.current
      tsfSessionIdRef.current = null
      void deleteTsfSession(sid).catch(() => { })
    }
    setTsfSession(null)
    setTsfProgress(null)
    onSidebarSlotChange?.(null)
    void saveWorkspace({ deterministicDraft: null, artifact: null }).catch((cause) => setError(String(cause)))
    setLoading(false)
    setPreview(null)
  }

  function updateFile(nextFile: File | null, openMigration = view === 'migration') {
    setFile(nextFile)
    clearAnalysis()
    if (nextFile && openMigration) {
      onViewChange?.('migration')
    }
    setError(null)
    if (nextFile) void analyse(nextFile)
  }

  function handleCollected(result: CollectionResult) {
    const resolvedVendor = result.vendor_id || result.preview.vendor || collectVendorId || 'fortigate'
    if (typeof rememberSourceDigest === 'function') {
      rememberSourceDigest(result.preview.source_evidence, result.preview.source_digest)
    }
    setError(null)
    setVendor(resolvedVendor)
    onViewChange?.('report')
    setPreview({ ...result.preview, vendor: resolvedVendor, acquisition: 'Live collection' })
  }

  const exportWorkbook = useCallback(async () => {
    if (!previewId || !preview?.source_evidence) return
    const request = analysisRequest.current
    const exportId = ++exportRequest.current
    exportController.current?.abort()
    const controller = new AbortController()
    exportController.current = controller
    const current = () => request === analysisRequest.current && exportId === exportRequest.current
    setExporting(true)
    setExportStatus('')
    setExportError(null)
    try {
      const blob = await downloadSourceWorkbook(vendor, preview.source_evidence, excelProfile, controller.signal)
      if (!current()) return
      const rawSource = String(preview.source_evidence.source_name || file?.name || '')
      const stem = rawSource
        .replace(/^.*[\\/]/, '')
        .replace(/\.[^.]+$/, '')
        .replace(/[^A-Za-z0-9._-]+/g, '_')
        .replace(/^_+|_+$/g, '')
      const targetName = stem ? `${stem}-${vendor}-report.xlsx` : `${vendor}-source-report.xlsx`
      const result = await saveBlobWithFallback(blob, targetName)
      if (!current()) return
      if (result.status === 'cancelled') setExportStatus('Workbook export cancelled.')
      else if (result.status === 'saved') setExportStatus(`${vendor} ${excelProfile.toUpperCase()} workbook saved: ${result.path || result.filename}.`)
      else setExportStatus(`${vendor} ${excelProfile.toUpperCase()} workbook ready. Download started: ${result.filename}.`)
    } catch (cause) {
      if (current() && !controller.signal.aborted) setExportError(cause instanceof Error ? cause.message : 'Workbook export failed')
    } finally {
      if (current()) {
        setExporting(false)
        exportController.current = null
      }
    }
  }, [previewId, preview, vendor, excelProfile, file])

  useEffect(() => {
    if (!onWorkspaceActionsChange) return
    if (!preview) {
      onWorkspaceActionsChange(null)
      return
    }
    onWorkspaceActionsChange({
      canSearch,
      excelProfile,
      exporting,
      chatOpen,
      onToggleChat: () => setChatOpen((current) => !current),
      onOpenSearch: () => setSearchOpen(true),
      onExcelProfileChange: setExcelProfile,
      onExportExcel: () => void exportWorkbook(),
    })
  }, [
    onWorkspaceActionsChange,
    preview,
    canSearch,
    excelProfile,
    exporting,
    chatOpen,
    setExcelProfile,
    exportWorkbook,
  ])

  useEffect(() => () => {
    onWorkspaceActionsChange?.(null)
  }, [onWorkspaceActionsChange])

  if (!workspaceReady) return <LoadingState label="Restoring browser workspace…" />

  const vendorDisplay = vendor === 'palo_alto'
    ? 'Palo Alto PAN-OS'
    : vendor === 'fortigate'
      ? 'FortiGate FortiOS'
      : vendor === 'checkpoint'
        ? 'Check Point'
        : vendor === 'cisco_asa'
          ? 'Cisco ASA'
          : vendor === 'juniper_srx'
            ? 'Juniper SRX'
            : 'Firewall'

  const fortigatePairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'fortigate')
  const paloAltoPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'palo_alto')
  const activeCollectVendor = collectVendors?.find((item) => item.vendor_id === collectVendorId) ?? collectVendors?.[0]

  return (
    <main className="feature-content">
      {!preview && !tsfSession && view === 'report' && (
        <section id="source-configuration" className="source-configuration fw-landing-panel" aria-label="Source configuration">
          <div className="fw-landing-header">
            <div className="fw-landing-eyebrow">Mode 1 · Read Config</div>
            <h2 className="fw-landing-title">Inspect firewall configurations</h2>
            <p className="fw-landing-desc">
              Audit policies, objects, interfaces, VPNs, and security posture from an exported config or TSF archive.
            </p>
          </div>

          <FileUpload
            maxBytes={maxConfigUploadBytes}
            maxBytesForFile={(selected) =>
              detectUploadKind(selected.name) === 'tsf'
                ? tsfMaxZipMb * 1024 * 1024
                : maxConfigUploadBytes
            }
            file={file}
            onChange={updateFile}
            title="Drop a config file or TSF archive here"
            helpText={`Auto-detects vendor · Configs up to ${maxUploadMb} MB · TSF up to ${tsfMaxZipMb} MB · Processed in memory only`}
          >
            {loading ? (
              tsfProgress ? (
                <div className="tsf-upload-progress" role="status" aria-live="polite">
                  <div className="tsf-progress-track">
                    <div
                      className="tsf-progress-fill"
                      style={{ width: `${Math.round(Math.max(0.03, Math.min(1, tsfProgress.progress)) * 100)}%` }}
                    />
                  </div>
                  <div className="tsf-progress-meta">
                    <span>{tsfProgress.message}</span>
                    <span>{Math.round(tsfProgress.progress * 100)}%</span>
                  </div>
                </div>
              ) : (
                <LoadingState label="Detecting vendor and preparing configuration inventory…" />
              )
            ) : error ? (
              <>
                <ErrorBanner message={error} />
                <Button type="button" className="text-button" onClick={() => void analyse()}>Retry</Button>
              </>
            ) : null}
          </FileUpload>

          <div className="fw-supported-strip" aria-label="Supported configuration formats">
            <span className="fw-supported-label">Supported formats</span>
            <div className="fw-supported-chips">
              <span className="fw-supported-chip"><strong>PAN-OS</strong> <code>.xml</code></span>
              <span className="fw-supported-chip"><strong>FortiGate</strong> <code>.conf · .cfg · .txt</code></span>
              <span className="fw-supported-chip"><strong>Check Point</strong> <code>initial · .json · .txt · .cfg</code></span>
              <span className="fw-supported-chip"><strong>Cisco ASA</strong> <code>.cfg · .txt · .conf</code></span>
              <span className="fw-supported-chip"><strong>Juniper SRX</strong> <code>.set · .txt · .conf</code></span>
              <span className="fw-supported-chip"><strong>PA TSF</strong> <code>.zip · .tgz · .tar.gz</code></span>
            </div>
          </div>
        </section>
      )}

      {!preview && !tsfSession && view === 'collect' && (
        <section id="live-collection-panel" className="source-configuration fw-landing-panel" aria-label="Live device collection">
          <div className="fw-landing-header">
            <div className="fw-landing-eyebrow">Mode 2 · Live Collect</div>
            <h2 className="fw-landing-title">Collect configuration from a live firewall</h2>
            <p className="fw-landing-desc">
              Connect read-only to a supported firewall appliance to retrieve its running configuration, open the full analysis report, and save a reusable JSON snapshot.
            </p>
          </div>

          {!liveDeviceAccess ? (
            <div className="fw-mode-notice">
              <AlertBox tone="info" title="Available in Local / Desktop mode only">
                <p>
                  Live device collection is disabled in public web mode because it requires direct loopback access (<code>WEB_MODE=local</code>). Use Read Config to upload an exported configuration or snapshot instead.
                </p>
              </AlertBox>
              <div className="fw-landing-actions">
                <Button type="button" variant="secondary" onClick={() => onViewChange?.('report')}>
                  Switch to Read Config
                </Button>
              </div>
            </div>
          ) : collectVendorsError ? (
            <ErrorBanner message={collectVendorsError} />
          ) : collectVendors === null ? (
            <LoadingState label="Loading live collection connectors…" />
          ) : collectVendors.length === 0 ? (
            <AlertBox tone="warn" title="No live collection connectors available">
              <p>No vendors reported live collection support on this server.</p>
            </AlertBox>
          ) : (
            <div className="fw-collect-body">
              <VendorSelect
                value={activeCollectVendor?.vendor_id ?? ''}
                onChange={setCollectVendorId}
                vendors={collectVendors}
              />
              <LiveCollection
                vendor={activeCollectVendor}
                onCollected={handleCollected}
              />
            </div>
          )}
        </section>
      )}

      {!preview && !tsfSession && view === 'migration' && (
        <section id="convert-config-panel" className="source-configuration fw-landing-panel" aria-label="Convert configuration">
          <div className="fw-landing-header">
            <div className="fw-landing-eyebrow">Mode 3 · Convert Config</div>
            <h2 className="fw-landing-title">Convert firewall configurations</h2>
            <p className="fw-landing-desc">
              Upload a FortiGate or Palo Alto PAN-OS configuration to jump straight into target platform selection, interface/zone mapping, and target CLI/JSON generation.
            </p>
          </div>

          <div className="fw-migration-pairs-grid" aria-label="Supported migration pairs">
            <div className="vendor-card">
              <div className="vendor-card-head">
                <div>
                  <h3>From FortiGate (.conf · .cfg · .txt)</h3>
                  <p>Convert FortiOS policies, objects, NAT, routes, and VPNs</p>
                </div>
                <span className="fw-badge fw-badge-warn">{fortigatePairs.length} targets</span>
              </div>
              <div className="vendor-card-meta">
                {fortigatePairs.map((pair) => (
                  <span key={pair.id} className="fw-badge fw-badge-muted">{pair.targetLabel}</span>
                ))}
              </div>
            </div>

            <div className="vendor-card">
              <div className="vendor-card-head">
                <div>
                  <h3>From Palo Alto PAN-OS (.xml)</h3>
                  <p>Convert PAN-OS security rules, objects, zones, NAT, and VPNs</p>
                </div>
                <span className="fw-badge fw-badge-info">{paloAltoPairs.length} targets</span>
              </div>
              <div className="vendor-card-meta">
                {paloAltoPairs.map((pair) => (
                  <span key={pair.id} className="fw-badge fw-badge-muted">{pair.targetLabel}</span>
                ))}
              </div>
            </div>
          </div>

          <FileUpload
            maxBytes={maxConfigUploadBytes}
            file={file}
            onChange={(nextFile) => updateFile(nextFile, true)}
            title="Drop source configuration (.xml, .conf, .cfg, .txt) to start conversion"
            helpText={`FortiGate or Palo Alto PAN-OS configs up to ${maxUploadMb} MB · Opens directly on Convert / Migrate`}
          >
            {loading ? (
              <LoadingState label="Detecting vendor and preparing conversion workspace…" />
            ) : error ? (
              <>
                <ErrorBanner message={error} />
                <Button type="button" className="text-button" onClick={() => void analyse()}>Retry</Button>
              </>
            ) : null}
          </FileUpload>

          {liveDeviceAccess && (
            <div className="fw-landing-actions">
              <Button
                type="button"
                variant="secondary"
                className="button-compact"
                onClick={() => onViewChange?.('collect')}
              >
                Or collect from a live device
              </Button>
            </div>
          )}
        </section>
      )}

      {!preview && !tsfSession && view === 'sanitize' && (
        <ConfigurationSanitizerPanel
          onOpenSanitized={(nextFile) => {
            onViewChange?.('report')
            updateFile(nextFile, false)
          }}
        />
      )}

      {tsfSession && (
        <div className="workflow-panel">
          <TsfExplorer
            key={tsfSession.sessionId}
            session={tsfSession}
            onSidebarSlotChange={onSidebarSlotChange}
          />
        </div>
      )}

      {preview && view === 'migration' && (
        <div className="workflow-panel">
          {(vendor === 'fortigate' || vendor === 'palo_alto') && preview.source_evidence ? (
            <UnifiedMigrationWorkflow
              key={previewId}
              preview={preview}
              sourceEvidence={preview.source_evidence}
              sourceKey={preview.source_digest || String(preview.source_evidence.source_name || preview.vendor)}
              onSidebarSlotChange={onSidebarSlotChange}
              onSwitchToReadConfig={() => onViewChange?.('report')}
            />
          ) : (
            <section className="source-configuration fw-landing-panel" aria-label="Convert configuration unavailable">
              <AlertBox tone="info" title={`Conversion is not available for ${vendorDisplay}`}>
                <p>
                  Configuration conversion currently supports FortiGate and Palo Alto PAN-OS source configurations. You can still inspect this configuration in Read Config.
                </p>
              </AlertBox>
              <div className="fw-landing-actions">
                <Button type="button" variant="secondary" onClick={() => onViewChange?.('report')}>
                  Inspect in Read Config
                </Button>
              </div>
            </section>
          )}
        </div>
      )}

      {preview && view !== 'migration' && (
        <div className="workflow-panel">
          <SourceReport
            key={previewId}
            data={preview}
            initialSection="Overview"
            allowMigration={false}
            liveDeviceAccess={liveDeviceAccess}
            excelProfile={excelProfile}
            onExcelProfileChange={setExcelProfile}
            exporting={exporting}
            exportStatus={exportStatus}
            onDismissExportStatus={() => setExportStatus('')}
            exportError={exportError}
            onExport={() => void exportWorkbook()}
          />
        </div>
      )}

      {error && preview && <ErrorBanner message={error} />}

      {preview && canSearch && preview.source_evidence && (
        <QuickSearchModal
          open={searchOpen}
          onClose={() => setSearchOpen(false)}
          vendor={vendor}
          sourceEvidence={preview.source_evidence}
        />
      )}

      {preview && (
        <ConfigChatWidget
          vendor={vendorDisplay}
          filename={String(preview.source_evidence?.source_name || file?.name || 'config')}
          preview={preview}
          open={chatOpen}
          onOpenChange={setChatOpen}
          hideFloatingTrigger
        />
      )}
    </main>
  )
}
