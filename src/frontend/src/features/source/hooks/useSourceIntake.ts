import { useCallback, useEffect, useRef, useState } from 'react'
import type { WorkspaceMode } from '../../../components/layout/Sidebar'
import { deleteTsfSession, fetchTsfProgress, uploadTsfArchive } from '../../tsf/tsfApi'
import type { TsfSessionInfo } from '../../tsf/types'
import { detectArchiveKind, detectUploadKindFromContent, detectUploadKind } from '../autoDetect'
import { isCheckpointBackupArchive } from '../checkpointBackupApi'
import { getDesktopApi } from '../../../platform/desktop/bridge'
import { openNativeFmcBackup, deleteFmcBackup, selectFmcBackupRevision, uploadFmcBackup, type FmcBackupCatalog } from '../fmcBackupApi'
import type { CollectionResult } from '../LiveCollection'
import { browserArchiveRuntime } from '../browserArchive'
import { loadSourceVendors, previewCheckpointBackup, previewSource, rememberSourceDigest } from '../sourceApi'
import type { SourcePreviewData, SourceVendor, SourceVendorOption } from '../types'

export function useSourceIntake(params: {
  liveDeviceAccess: boolean
  offlineBackupEnabled?: boolean
  tsfEnabled?: boolean
  backendStartupState?: 'starting' | 'ready' | 'failed'
  view: WorkspaceMode
  onViewChange?: (view: WorkspaceMode) => void
  onClearExternal: () => void
}) {
  const { liveDeviceAccess, offlineBackupEnabled = liveDeviceAccess, tsfEnabled = true, backendStartupState = 'ready', view, onViewChange, onClearExternal } = params
  const [vendor, setVendor] = useState<SourceVendor>('')
  const [file, setFile] = useState<File | null>(null)
  const [nativeArchiveName, setNativeArchiveName] = useState<string | null>(null)
  const [preview, setPreview] = useState<SourcePreviewData | null>(null)
  const [tsfSession, setTsfSession] = useState<TsfSessionInfo | null>(null)
  const [tsfProgress, setTsfProgress] = useState<{ progress: number; message: string; indeterminate?: boolean; cancelling?: boolean } | null>(null)
  const [backupCatalog, setBackupCatalog] = useState<FmcBackupCatalog | null>(null)
  const backupIdRef = useRef<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [collectVendors, setCollectVendors] = useState<SourceVendorOption[] | null>(null)
  const [collectVendorsError, setCollectVendorsError] = useState<string | null>(null)
  const [collectVendorId, setCollectVendorId] = useState<SourceVendor>('')

  const checkpointBackupRef = useRef(false)
  const selectedVendorRef = useRef<SourceVendor>('auto')
  const analysisRequest = useRef(0)
  const pendingFile = useRef<File | null>(null)
  const archiveAbort = useRef<AbortController | null>(null)
  const revisionRead = useRef<{ cancelled: boolean } | null>(null)
  const tsfSessionIdRef = useRef<string | null>(null)

  useEffect(() => {
    if (!browserArchiveRuntime) return
    const onProgress = (event: Event) => {
      if (!archiveAbort.current || revisionRead.current?.cancelled) return
      const { stage, fraction } = (event as CustomEvent<{ stage: string; fraction: number | null }>).detail
      const labels: Record<string, string> = { mounting: 'Mounting local archive…', indexing: 'Indexing archive…',
        extracting: 'Extracting selected files…', 'preparing preview': 'Preparing preview…', mapping: 'Mapping configuration…',
        tsf_extracting: 'Extracting TSF archive…', tsf_indexing: 'Building TSF file index…',
        revision_links: 'Reading archived CLI…', lina_and_cleanup: 'Reading manager metadata…' }
      if (labels[stage]) setTsfProgress(previous => ({ progress: fraction ?? previous?.progress ?? 0,
        message: labels[stage], indeterminate: fraction == null }))
    }
    addEventListener('fwmigrate-archive-progress', onProgress)
    return () => removeEventListener('fwmigrate-archive-progress', onProgress)
  }, [])

  useEffect(() => {
    tsfSessionIdRef.current = tsfSession?.sessionId ?? null
  }, [tsfSession])

  useEffect(() => () => {
    analysisRequest.current++
    archiveAbort.current?.abort()
    if (backupIdRef.current) void deleteFmcBackup(backupIdRef.current).catch(() => {})
    if (tsfSessionIdRef.current) {
      void deleteTsfSession(tsfSessionIdRef.current).catch(() => { })
    }
  }, [])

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

  function fmcProgress(request: number, stage: string, fraction: number | null) {
    if (request !== analysisRequest.current || revisionRead.current?.cancelled) return
    const labels: Record<string, string> = {
      starting: 'Starting archive processing…', uploading: 'Uploading FMC archive…',
      indexing: 'Discovering archived firewalls…', extracting: 'Extracting selected firewall…',
      selected_artifacts_and_database: 'Mapping deployment records…',
      native_mapping_and_snapshot: 'Resolving revision links…',
      revision_links: 'Reading archived CLI…', lina_and_cleanup: 'Reading manager metadata…',
      manager_metadata: 'Resolving configuration relationships…',
      derived_views: 'Validating configuration…', inventory_and_validation: 'Preparing report…',
      'preparing preview': 'Preparing report…',
    }
    setTsfProgress({ progress: fraction ?? 0, message: labels[stage] ?? 'Processing FMC archive…', indeterminate: fraction == null })
  }

  async function openNativeBackup() {
    const picker = getDesktopApi()?.open_fmc_backup
    if (!picker || loading || !offlineBackupEnabled || view !== 'report') return
    try {
      const picked = await picker()
      if (picked.cancelled) return
      if (!picked.selected || !picked.filename || !picked.fmc_file_token) throw new Error(picked.error || 'Could not open FMC archive')
      clearAnalysis()
      setFile(null)
      setNativeArchiveName(picked.filename)
      setError(null)
      setLoading(true)
      const request = ++analysisRequest.current
      archiveAbort.current = new AbortController()
      fmcProgress(request, 'indexing', null)
      try {
        const catalog = await openNativeFmcBackup(picked.fmc_file_token, archiveAbort.current.signal,
          (stage, fraction) => fmcProgress(request, stage, fraction))
        if (request !== analysisRequest.current) {
          void deleteFmcBackup(catalog.backup_id).catch(() => {})
          return
        }
        backupIdRef.current = catalog.backup_id
        setBackupCatalog(catalog)
      } catch (cause) {
        if (request === analysisRequest.current) setError(cause instanceof Error ? cause.message : 'FMC archive opening failed')
      } finally {
        if (request === analysisRequest.current) { setLoading(false); setTsfProgress(null); archiveAbort.current = null }
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'FMC file selection failed')
    }
  }

  async function analyse(sourceFile = file) {
    if (!sourceFile) return
    const request = ++analysisRequest.current
    if (checkpointBackupRef.current) {
      if (!offlineBackupEnabled || view !== 'report') {
        setError('Check Point backup reading is available only in an offline Read Config workspace.')
        return
      }
      if (!isCheckpointBackupArchive(sourceFile.name)) {
        setError('Select a Check Point .zip, .tgz or .tar.gz backup.')
        return
      }
      setLoading(true)
      setError(null)
      try {
        archiveAbort.current = new AbortController()
        setTsfProgress({ progress: 0, message: 'Reading Check Point backup…', indeterminate: true })
        const result = await previewCheckpointBackup(sourceFile, archiveAbort.current.signal)
        if (request !== analysisRequest.current) return
        setVendor('checkpoint')
        setPreview({ ...result, vendor: 'checkpoint', acquisition: 'Check Point backup (partial)' })
      } catch (cause) {
        if (request === analysisRequest.current) setError(cause instanceof Error ? cause.message : 'Check Point backup upload failed')
      } finally {
        if (request === analysisRequest.current) { setLoading(false); setTsfProgress(null); archiveAbort.current = null }
      }
      return
    }
    const selectedVendor = view === 'report' ? selectedVendorRef.current : 'auto'
    const detected = detectUploadKind(sourceFile.name) === 'fmc_backup'
      ? 'fmc_backup' : detectUploadKindFromContent(sourceFile.name, await sourceFile.slice(0, 16384).text())
    if (request !== analysisRequest.current) return
    if (
      selectedVendor === 'auto'
      && detected === 'tsf'
      && offlineBackupEnabled
      && view === 'report'
      && isCheckpointBackupArchive(sourceFile.name)
    ) {
      const archiveKind = await detectArchiveKind(sourceFile)
      if (request !== analysisRequest.current) return
      if (archiveKind === 'checkpoint_backup') {
        setLoading(true)
        setError(null)
        try {
          archiveAbort.current = new AbortController()
          setTsfProgress({ progress: 0, message: 'Reading Check Point backup…', indeterminate: true })
          const result = await previewCheckpointBackup(sourceFile, archiveAbort.current.signal)
          if (request !== analysisRequest.current) return
          setVendor('checkpoint')
          setPreview({ ...result, vendor: 'checkpoint', acquisition: 'Check Point backup (partial)' })
        } catch (cause) {
          if (request === analysisRequest.current) setError(cause instanceof Error ? cause.message : 'Check Point backup upload failed')
        } finally {
          if (request === analysisRequest.current) { setLoading(false); setTsfProgress(null); archiveAbort.current = null }
        }
        return
      }
    }
    if (detected === 'unknown' && selectedVendor === 'auto') {
      setError(
        'Unsupported file type. Upload a FortiGate (.conf, .cfg, .txt), Palo Alto PAN-OS (.xml), Check Point (initial, .json, .txt, .cfg), Cisco ASA (.cfg, .txt, .conf), Cisco FMC (.json), Juniper SRX (.set, .txt, .conf), or Palo Alto TSF (.zip, .tgz, .tar.gz) archive.',
      )
      return
    }

    setLoading(true)
    setError(null)
    if (browserArchiveRuntime && (detected === 'tsf' || detected === 'fmc_backup')) {
      archiveAbort.current = new AbortController()
      setTsfProgress({ progress: 0, message: 'Mounting local archive…', indeterminate: true })
    }
    if (detected === 'fmc_backup') {
      if (!offlineBackupEnabled || view !== 'report') {
        setError('FMC TAR backups are available only in Read Config.')
        setLoading(false)
        archiveAbort.current = null
        return
      }
      setBackupCatalog(null)
      if (!browserArchiveRuntime) {
        archiveAbort.current = new AbortController()
        fmcProgress(request, 'uploading', 0)
      }
      try {
        const catalog = await uploadFmcBackup(sourceFile, archiveAbort.current?.signal,
          (stage, fraction) => fmcProgress(request, stage, fraction))
        if (request !== analysisRequest.current) {
          void deleteFmcBackup(catalog.backup_id).catch(() => {})
          return
        }
        backupIdRef.current = catalog.backup_id
        setBackupCatalog(catalog)
      } catch (cause) {
        if (request === analysisRequest.current) setError(cause instanceof Error ? cause.message : 'FMC backup upload failed')
      } finally {
        if (request === analysisRequest.current) { setLoading(false); setTsfProgress(null); archiveAbort.current = null }
      }
      return
    }
    if (detected === 'tsf') {
      if (!tsfEnabled || view !== 'report') {
        setError('PAN-OS TSF archives are available in a supported Read Config workspace.')
        setLoading(false)
        setTsfProgress(null)
        archiveAbort.current = null
        return
      }
      if (!browserArchiveRuntime) setTsfProgress({ progress: 0.02, message: 'Uploading TSF archive…' })
      try {
        const uploadRes = await uploadTsfArchive(sourceFile, archiveAbort.current?.signal)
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
        if (request === analysisRequest.current) { setLoading(false); archiveAbort.current = null }
      }
      return
    }

    setTsfProgress(null)
    try {
      const result = await previewSource(sourceFile, selectedVendor)
      if (request !== analysisRequest.current) return
      const resolvedVendor = result.vendor || (selectedVendor !== 'auto' ? selectedVendor : (
        detected === 'palo_alto' ? 'palo_alto'
          : detected === 'checkpoint' ? 'checkpoint'
            : detected === 'juniper_srx' ? 'juniper_srx'
              : detected === 'cisco_asa' ? 'cisco_asa'
                : detected === 'cisco_ftd' ? 'cisco_ftd'
                  : 'fortigate'
      ))
      setVendor(resolvedVendor)
      setPreview({ ...result, vendor: resolvedVendor, acquisition: 'Uploaded configuration' })
    } catch (cause) {
      if (request !== analysisRequest.current) return
      setError(cause instanceof Error ? cause.message : 'Analysis failed')
    } finally {
      if (request === analysisRequest.current) setLoading(false)
    }
  }

  async function selectBackup(archiveId: string, revision: string, cliMember?: string) {
    const token = backupIdRef.current
    if (!token || !backupCatalog || revisionRead.current) return
    const read = { cancelled: false }
    revisionRead.current = read
    const request = ++analysisRequest.current
    setLoading(true)
    setError(null)
    archiveAbort.current = new AbortController()
    setTsfProgress({ progress: 0, message: 'Extracting selected revision…', indeterminate: true })
    try {
      const result = await selectFmcBackupRevision(token, archiveId, revision, cliMember, archiveAbort.current?.signal,
        (stage, fraction) => fmcProgress(request, stage, fraction))
      if (request !== analysisRequest.current || read.cancelled) return
      setVendor('cisco_ftd')
      setPreview({ ...result, vendor: 'cisco_ftd', acquisition: 'FMC backup (partial)' })
    } catch (cause) {
      if (request === analysisRequest.current && !read.cancelled) {
        setError(cause instanceof Error ? cause.message : 'FMC revision extraction failed')
      }
    } finally {
      if (revisionRead.current === read) revisionRead.current = null
      if (request === analysisRequest.current) { setLoading(false); setTsfProgress(null); archiveAbort.current = null }
    }
  }

  const reopenBackup = useCallback(() => {
    if (!backupCatalog || !backupIdRef.current) return
    onClearExternal()
    analysisRequest.current++
    setPreview(null)
    setError(null)
    setLoading(false)
  }, [backupCatalog, onClearExternal])

  function clearAnalysis() {
    pendingFile.current = null
    onClearExternal()
    analysisRequest.current++
    revisionRead.current = null
    archiveAbort.current?.abort()
    archiveAbort.current = null
    if (backupIdRef.current) {
      const token = backupIdRef.current
      backupIdRef.current = null
      void deleteFmcBackup(token).catch(() => {})
    }
    setBackupCatalog(null)
    setNativeArchiveName(null)
    if (tsfSessionIdRef.current) {
      const sid = tsfSessionIdRef.current
      tsfSessionIdRef.current = null
      void deleteTsfSession(sid).catch(() => { })
    }
    setTsfSession(null)
    setTsfProgress(null)
    setLoading(false)
    setPreview(null)
  }

  function cancelArchive() {
    const read = revisionRead.current
    if (read && backupIdRef.current) {
      if (read.cancelled) return
      read.cancelled = true
      setTsfProgress({ progress: 0, indeterminate: true, cancelling: true,
        message: browserArchiveRuntime ? 'Cancelling selection · finishing current extraction…' : 'Cancelling revision extraction…' })
      // Aborting the browser request terminates the worker and loses the mounted archive.
      // Let it settle and discard its result; native operations support cooperative abort.
      if (!browserArchiveRuntime) archiveAbort.current?.abort()
      return
    }
    pendingFile.current = null
    clearAnalysis()
    setFile(null)
    setError('Archive processing cancelled. Select the archive again to retry.')
  }

  function updateFile(nextFile: File | null, openMigration = view === 'migration', checkpointBackup = false, sourceVendor: SourceVendor = 'auto') {
    checkpointBackupRef.current = checkpointBackup
    selectedVendorRef.current = sourceVendor
    setFile(nextFile)
    clearAnalysis()
    if (nextFile && openMigration) {
      onViewChange?.('migration')
    }
    setError(null)
    pendingFile.current = null
    if (nextFile && backendStartupState === 'starting') {
      pendingFile.current = nextFile
      setLoading(true)
      setTsfProgress({ progress: 0, message: 'Waiting for local runtime…', indeterminate: true })
    } else if (nextFile && backendStartupState === 'ready') void analyse(nextFile)
  }

  useEffect(() => {
    if (!pendingFile.current || backendStartupState === 'starting') return
    const queued = pendingFile.current
    pendingFile.current = null
    if (backendStartupState === 'ready') void analyse(queued)
    else {
      setLoading(false)
      setTsfProgress(null)
      setError('Local runtime failed to start. Retry the connection and select the file again.')
    }
    // Re-run only when readiness or confirmed capability changes; queued file is consumed once.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [backendStartupState, offlineBackupEnabled, tsfEnabled])

  function handleCollected(result: CollectionResult) {
    const preview = result.preview
    if (!preview) return
    clearAnalysis()
    setLoading(false)
    const resolvedVendor = result.vendor_id || preview.vendor || collectVendorId || 'fortigate'
    const evidence = result.snapshot
    if (typeof rememberSourceDigest === 'function') {
      rememberSourceDigest(evidence, preview.source_digest)
    }
    setError(null)
    setVendor(resolvedVendor)
    onViewChange?.('report')
    setPreview({ ...preview, source_evidence: evidence, vendor: resolvedVendor, acquisition: 'Live collection' })
  }

  return {
    vendor,
    setVendor,
    file,
    nativeArchiveName,
    openNativeBackup,
    preview,
    setPreview,
    tsfSession,
    tsfProgress,
    cancelArchive,
    backupCatalog,
    selectBackup,
    reopenBackup,
    loading,
    error,
    setError,
    collectVendors,
    collectVendorsError,
    collectVendorId,
    setCollectVendorId,
    analysisRequest,
    analyse,
    updateFile,
    handleCollected,
  }
}
