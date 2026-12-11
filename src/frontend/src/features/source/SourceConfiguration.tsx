import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import type { WorkspaceTopbarActions } from '../../components/layout/PageHeader'
import type { WorkspaceMode } from '../../components/layout/Sidebar'
import { useWorkspaceOptional } from '../../context/useWorkspace'
import { restoreWorkspace, saveWorkspace } from '../../storage/workspaceStore'
import { saveBlobWithFallback } from '../../utils/desktop'
import { deleteTsfSession, fetchTsfProgress, uploadTsfArchive } from '../tsf/tsfApi'
import type { TsfSessionInfo } from '../tsf/types'
import { detectUploadKind } from './autoDetect'
import type { CollectionResult } from './LiveCollection'
import { downloadSourceWorkbook, getEvidenceIdentity, loadSourceVendors, previewSource, rememberSourceDigest, saveSourceWorkbookOverDesktopIpc } from './sourceApi'
import { SourceIntakeView } from './SourceIntakeView'
import { WorkspaceRouter } from './WorkspaceRouter'
import type { SourcePreviewData, SourceVendor, SourceVendorOption } from './types'
import './SourceConfiguration.css'

export type WorkflowView = WorkspaceMode

const VENDOR_LABELS: Record<string, string> = {
  palo_alto: 'Palo Alto PAN-OS',
  fortigate: 'FortiGate FortiOS',
  checkpoint: 'Check Point',
  cisco_asa: 'Cisco ASA',
  juniper_srx: 'Juniper SRX',
}

export function SourceConfiguration({
  view: viewProp,
  liveDeviceAccess: liveDeviceAccessProp,
  tsfMaxZipMb: tsfMaxZipMbProp,
  maxUploadMb: maxUploadMbProp,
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
  const workspace = useWorkspaceOptional()
  const view = viewProp ?? workspace?.activeMode ?? 'report'
  const liveDeviceAccess = liveDeviceAccessProp ?? workspace?.liveDeviceAccess ?? false
  const tsfMaxZipMb = tsfMaxZipMbProp ?? workspace?.tsfMaxZipMb ?? 500
  const maxUploadMb = maxUploadMbProp ?? workspace?.maxUploadMb ?? 500
  const handleViewChange = onViewChange ?? workspace?.setActiveMode
  const handleActionsChange = onWorkspaceActionsChange ?? workspace?.setWorkspaceActions
  const handleSidebarSlotChange = onSidebarSlotChange ?? workspace?.setSidebarSlot

  const maxConfigUploadBytes = maxUploadMb * 1024 * 1024
  const [vendor, setVendor] = useState<SourceVendor>('')
  const [file, setFile] = useState<File | null>(null)
  const [preview, setPreview] = useState<SourcePreviewData | null>(null)
  const [tsfSession, setTsfSession] = useState<TsfSessionInfo | null>(null)
  const [tsfProgress, setTsfProgress] = useState<{ progress: number; message: string } | null>(null)
  const previewId = useMemo(
    () => getEvidenceIdentity(preview?.source_evidence, preview?.source_digest),
    [preview?.source_digest, preview?.source_evidence],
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

  const setWorkspaceMeta = workspace?.setWorkspaceMeta

  useEffect(() => {
    if (!setWorkspaceMeta) return
    if (tsfSession) {
      setWorkspaceMeta({
        vendorLabel: 'Palo Alto TSF',
        filename: tsfSession.filename,
        activeSection: 'TSF Explorer',
        reportSections: [{ label: 'TSF Explorer', count: tsfSession.totalFiles }],
      })
      return
    }
    if (!preview) {
      setWorkspaceMeta(null)
      return
    }
    if (view === 'migration' || view === 'portable_cli') {
      setWorkspaceMeta({
        vendorLabel: VENDOR_LABELS[vendor] ?? 'Firewall',
        filename: String(preview.source_evidence?.source_name || file?.name || 'config'),
        activeSection: view === 'portable_cli' ? 'Portable CLI' : 'Convert Config',
        reportSections: [],
      })
    }
  }, [preview, tsfSession, view, vendor, file, setWorkspaceMeta])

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
    handleSidebarSlotChange?.(null)
    void saveWorkspace({ deterministicDraft: null, artifact: null }).catch((cause) => setError(String(cause)))
    setLoading(false)
    setPreview(null)
  }

  function updateFile(nextFile: File | null, openMigration = view === 'migration') {
    setFile(nextFile)
    clearAnalysis()
    if (nextFile && openMigration) {
      handleViewChange?.('migration')
    }
    setError(null)
    if (nextFile) void analyse(nextFile)
  }

  function handleCollected(result: CollectionResult) {
    const resolvedVendor = result.vendor_id || result.preview.vendor || collectVendorId || 'fortigate'
    const evidence = result.snapshot
    if (typeof rememberSourceDigest === 'function') {
      rememberSourceDigest(evidence, result.preview.source_digest)
    }
    setError(null)
    setVendor(resolvedVendor)
    handleViewChange?.('report')
    setPreview({ ...result.preview, source_evidence: evidence, vendor: resolvedVendor, acquisition: 'Live collection' })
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
      const rawSource = String(preview.source_evidence.source_name || file?.name || '')
      const stem = rawSource
        .replace(/^.*[\\/]/, '')
        .replace(/\.[^.]+$/, '')
        .replace(/[^A-Za-z0-9._-]+/g, '_')
        .replace(/^_+|_+$/g, '')
      const targetName = stem ? `${stem}-${vendor}-report.xlsx` : `${vendor}-source-report.xlsx`
      const ipcSave = await saveSourceWorkbookOverDesktopIpc(
        vendor, preview.source_evidence, excelProfile, targetName, controller.signal,
      )
      if (!current()) return
      if (ipcSave) {
        if (ipcSave.status === 'cancelled') setExportStatus('Workbook export cancelled.')
        else setExportStatus(`${vendor} ${excelProfile.toUpperCase()} workbook saved: ${ipcSave.path || ipcSave.filename}.`)
        return
      }
      const blob = await downloadSourceWorkbook(vendor, preview.source_evidence, excelProfile, controller.signal)
      if (!current()) return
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
    if (!handleActionsChange) return
    if (!preview) {
      handleActionsChange(null)
      return
    }
    handleActionsChange({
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
    handleActionsChange,
    preview,
    canSearch,
    excelProfile,
    exporting,
    chatOpen,
    setExcelProfile,
    exportWorkbook,
  ])

  useEffect(() => () => {
    handleActionsChange?.(null)
  }, [handleActionsChange])

  if (!workspaceReady) return <LoadingState label="Restoring browser workspace…" />

  const vendorDisplay = VENDOR_LABELS[vendor] ?? 'Firewall'
  const activeCollectVendor = collectVendors?.find((item) => item.vendor_id === collectVendorId) ?? collectVendors?.[0]
  const showIntake = !preview && !tsfSession && (view === 'report' || view === 'collect' || view === 'migration')

  return (
    <main className="feature-content">
      {showIntake && (
        <SourceIntakeView
          view={view}
          file={file}
          loading={loading}
          error={error}
          tsfProgress={tsfProgress}
          maxUploadMb={maxUploadMb}
          tsfMaxZipMb={tsfMaxZipMb}
          maxConfigUploadBytes={maxConfigUploadBytes}
          liveDeviceAccess={liveDeviceAccess}
          collectVendors={collectVendors}
          collectVendorsError={collectVendorsError}
          activeCollectVendor={activeCollectVendor}
          onSelectCollectVendor={setCollectVendorId}
          onCollected={handleCollected}
          onSelectFile={updateFile}
          onRetry={() => void analyse()}
          onSwitchView={(nextView) => handleViewChange?.(nextView)}
        />
      )}

      <WorkspaceRouter
        view={view}
        preview={preview}
        previewId={previewId}
        vendor={vendor}
        vendorDisplay={vendorDisplay}
        filename={String(preview?.source_evidence?.source_name || file?.name || 'config')}
        tsfSession={tsfSession}
        liveDeviceAccess={liveDeviceAccess}
        canSearch={canSearch}
        searchOpen={searchOpen}
        onCloseSearch={() => setSearchOpen(false)}
        chatOpen={chatOpen}
        onChatOpenChange={setChatOpen}
        excelProfile={excelProfile}
        onExcelProfileChange={setExcelProfile}
        exporting={exporting}
        exportStatus={exportStatus}
        onDismissExportStatus={() => setExportStatus('')}
        exportError={exportError}
        onExport={() => void exportWorkbook()}
        onViewChange={(nextView) => handleViewChange?.(nextView)}
        onOpenSanitized={(nextFile) => {
          handleViewChange?.('report')
          updateFile(nextFile, false)
        }}
        onSidebarSlotChange={handleSidebarSlotChange}
      />

      {error && preview && <ErrorBanner message={error} />}
    </main>
  )
}
