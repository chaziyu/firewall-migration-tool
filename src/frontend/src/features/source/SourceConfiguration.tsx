import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { RecoveryBoundary } from '../../components/common/RecoveryBoundary'
import { LoadingState } from '../../components/common/LoadingState'
import type { WorkspaceTopbarActions } from '../../components/layout/PageHeader'
import type { WorkspaceMode } from '../../components/layout/Sidebar'
import { useWorkspaceOptional } from '../../context/useWorkspace'
import { getEvidenceIdentity } from './sourceApi'
import { resetWorkspaceChat } from '../chat/chatApi'
import { ToolChatContext, type ToolChatSnapshot } from '../chat/workspaceChatContext'
import { SourceIntakeView } from './SourceIntakeView'
import type { FmcSelectionState } from './FmcBackupSelection'
import { WorkspaceRouter } from './WorkspaceRouter'
import type { SourcePreviewData } from './types'
import { useSourceIntake } from './hooks/useSourceIntake'
import { useWorkbookExport } from './hooks/useWorkbookExport'
import { useWorkspaceLifecycle } from './hooks/useWorkspaceLifecycle'
import './SourceConfiguration.css'

export type WorkflowView = WorkspaceMode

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
  const offlineBackupEnabled = workspace?.offlineBackupEnabled ?? liveDeviceAccess
  const backendStartupState = workspace?.backendStartupState ?? 'ready'
  const tsfEnabled = workspace?.tsfEnabled ?? true
  const retryCapabilities = workspace?.retryCapabilities ?? (() => undefined)
  const tsfMaxZipMb = tsfMaxZipMbProp ?? workspace?.tsfMaxZipMb ?? 500
  const maxUploadMb = maxUploadMbProp ?? workspace?.maxUploadMb ?? 500
  const handleViewChange = onViewChange ?? workspace?.setActiveMode
  const changeView = useCallback((nextView: WorkflowView) => handleViewChange?.(nextView), [handleViewChange])
  const handleActionsChange = onWorkspaceActionsChange ?? workspace?.setWorkspaceActions
  const handleSidebarSlotChange = onSidebarSlotChange ?? workspace?.setSidebarSlot

  const maxConfigUploadBytes = maxUploadMb * 1024 * 1024
  const [searchOpen, setSearchOpen] = useState(false)
  const [backupSelection, setBackupSelection] = useState<FmcSelectionState | null>(null)
  const [chatOpen, setChatOpen] = useState(false)
  const [chatStarted, setChatStarted] = useState(false)
  const [chatStatus, setChatStatus] = useState<'idle' | 'processing' | 'unread'>('idle')
  const changeChatOpen = useCallback((open: boolean) => {
    if (open) setChatStarted(true)
    setChatOpen(open)
  }, [])
  const [toolChatSnapshot, setToolChatSnapshot] = useState<ToolChatSnapshot | null>(null)
  const previousChatMode = useRef(view)
  useEffect(() => {
    if (previousChatMode.current !== view) {
      previousChatMode.current = view
      setChatOpen(false)
      setChatStarted(false)
      setChatStatus('idle')
      void resetWorkspaceChat()
    }
  }, [view])
  const clearExternalRef = useRef<() => void>(() => undefined)
  const clearExternal = useCallback(() => clearExternalRef.current(), [])

  const intake = useSourceIntake({
    liveDeviceAccess,
    offlineBackupEnabled,
    tsfEnabled,
    backendStartupState,
    view,
    onViewChange: handleViewChange,
    onClearExternal: clearExternal,
  })
  const reopenBackup = intake.reopenBackup
  const hasFmcReport = intake.preview?.source_evidence?.format === 'fmc-backup-session-v1' && Boolean(intake.backupCatalog)

  const previewId = useMemo(
    () => getEvidenceIdentity(intake.preview?.source_evidence, intake.preview?.source_digest, intake.preview?.evidence_id),
    [intake.preview?.source_digest, intake.preview?.source_evidence, intake.preview?.evidence_id],
  )

  const exporter = useWorkbookExport({
    preview: intake.preview,
    previewId,
    vendor: intake.vendor,
    file: intake.file,
    analysisRequestRef: intake.analysisRequest,
  })
  const {
    cancelExport,
    excelProfile,
    exporting,
    exportStatus,
    setExportStatus,
    exportError,
    setExcelProfile,
    exportWorkbook,
  } = exporter

  const handleLifecycleError = useCallback((message: string) => {
    intake.setError(message)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [intake.setError])

  const lifecycle = useWorkspaceLifecycle({
    preview: intake.preview,
    setPreview: intake.setPreview,
    vendor: intake.vendor,
    setVendor: intake.setVendor,
    file: intake.file,
    tsfSession: intake.tsfSession,
    view,
    onError: handleLifecycleError,
  })

  useEffect(() => {
    clearExternalRef.current = () => {
      cancelExport()
      setSearchOpen(false)
      setChatOpen(false)
      setChatStarted(false)
      setChatStatus('idle')
      void resetWorkspaceChat()
      handleSidebarSlotChange?.(null)
    }
  })

  useEffect(() => () => {
    cancelExport()
  }, [cancelExport])

  const canSearch = Boolean(
    intake.preview?.source_evidence && (intake.vendor === 'fortigate' || intake.vendor === 'palo_alto' || intake.vendor === 'cisco_ftd'),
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

  useEffect(() => {
    if (!handleActionsChange) return
    handleActionsChange({
      canSearch,
      canExport: Boolean(intake.preview) && view !== 'migration',
      excelProfile,
      exporting,
      chatOpen,
      chatStatus,
      onSelectFmcBackup: hasFmcReport ? reopenBackup : undefined,
      onToggleChat: intake.preview?.source_evidence?.format === 'fmc-backup-session-v1' ? undefined : () => changeChatOpen(!chatOpen),
      onOpenSearch: () => setSearchOpen(true),
      onExcelProfileChange: setExcelProfile,
      onExportExcel: () => void exportWorkbook(),
    })
  }, [
    handleActionsChange,
    intake.preview,
    view,
    canSearch,
    excelProfile,
    exporting,
    chatOpen,
    chatStatus,
    hasFmcReport,
    reopenBackup,
    changeChatOpen,
    setExcelProfile,
    exportWorkbook,
  ])

  useEffect(() => () => {
    handleActionsChange?.(null)
  }, [handleActionsChange])

  if (!lifecycle.workspaceReady) return <LoadingState label="Restoring browser workspace…" />

  const activeCollectVendor = intake.collectVendors?.find((item) => item.vendor_id === intake.collectVendorId) ?? intake.collectVendors?.[0]
  const showIntake = !intake.preview && !intake.tsfSession && (view === 'report' || view === 'collect' || view === 'migration')
  const openTsfConfiguration = (preview: SourcePreviewData) => {
    intake.setVendor('palo_alto')
    intake.setPreview({ ...preview, vendor: 'palo_alto', acquisition: 'TSF embedded configuration' })
    changeView('report')
  }
  const returnToTsf = () => {
    cancelExport()
    setSearchOpen(false)
    setChatOpen(false)
    setChatStarted(false)
    intake.setPreview(null)
    changeView('report')
  }

  return (
    <ToolChatContext.Provider value={setToolChatSnapshot}>
    <main className="feature-content">
      {showIntake && (
        <SourceIntakeView
          view={view}
          file={intake.file}
          nativeArchiveName={intake.nativeArchiveName}
          onOpenNativeBackup={intake.openNativeBackup}
          loading={intake.loading}
          error={intake.error}
          tsfProgress={intake.tsfProgress}
          backupCatalog={intake.backupCatalog}
          backupSelection={backupSelection}
          onBackupSelectionChange={setBackupSelection}
          onSelectBackup={intake.selectBackup}
          maxUploadMb={maxUploadMb}
          tsfMaxZipMb={tsfMaxZipMb}
          maxConfigUploadBytes={maxConfigUploadBytes}
          backendStartupState={backendStartupState}
          onRetryBackend={retryCapabilities}
          liveDeviceAccess={liveDeviceAccess}
          offlineBackupEnabled={offlineBackupEnabled}
          tsfEnabled={tsfEnabled}
          checkpointBackupMaxBytes={workspace?.checkpointBackupMaxBytes}
          fmcBackupMaxBytes={workspace?.fmcBackupMaxBytes}
          collectVendors={intake.collectVendors}
          collectVendorsError={intake.collectVendorsError}
          activeCollectVendor={activeCollectVendor}
          onSelectCollectVendor={intake.setCollectVendorId}
          onCollected={intake.handleCollected}
          onSelectFile={intake.updateFile}
          onCancelArchive={intake.cancelArchive}
          onRetry={() => void (intake.nativeArchiveName ? intake.openNativeBackup() : intake.analyse())}
          onSwitchView={(nextView) => handleViewChange?.(nextView)}
        />
      )}

      <RecoveryBoundary key={previewId}>
      <WorkspaceRouter
        view={view}
        preview={intake.preview}
        previewId={previewId}
        vendor={intake.vendor}
        vendorDisplay={lifecycle.vendorDisplay}
        filename={String(intake.preview?.source_evidence?.source_name || intake.file?.name || 'config')}
        tsfSession={intake.tsfSession}
        liveDeviceAccess={liveDeviceAccess}
        canSearch={canSearch}
        searchOpen={searchOpen}
        onCloseSearch={() => setSearchOpen(false)}
        chatOpen={chatOpen}
        chatStarted={chatStarted}
        onChatStatusChange={setChatStatus}
        toolChatSnapshot={toolChatSnapshot?.mode === view ? toolChatSnapshot : null}
        onChatOpenChange={changeChatOpen}
        excelProfile={excelProfile}
        onExcelProfileChange={setExcelProfile}
        exporting={exporting}
        exportStatus={exportStatus}
        onDismissExportStatus={() => setExportStatus('')}
        exportError={exportError}
        onExport={() => void exportWorkbook()}
        onViewChange={changeView}
        onOpenTsfConfiguration={openTsfConfiguration}
        onReturnToTsf={returnToTsf}
        onOpenSanitized={(nextFile) => {
          handleViewChange?.('report')
          intake.updateFile(nextFile, false)
        }}
        onSidebarSlotChange={handleSidebarSlotChange}
      />
      </RecoveryBoundary>

      {intake.error && intake.preview && <ErrorBanner message={intake.error} />}
    </main>
    </ToolChatContext.Provider>
  )
}
