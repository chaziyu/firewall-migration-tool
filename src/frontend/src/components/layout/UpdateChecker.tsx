import { useCallback, useEffect, useRef, useState } from 'react'
import { getDesktopApi } from '../../platform/desktop/bridge'

export interface UpdateCheckResponse {
  mode: 'cloud' | 'desktop' | 'source'
  checked: boolean
  current_version: string
  latest_version?: string
  update_available: boolean
  release_url?: string
  release_notes?: string
  can_auto_install: boolean
  native_update_staging?: boolean
  install_method?: 'installer' | 'portable_replace' | 'git_pull' | null
  error?: string
}

const SESSION_STATUS_KEY = 'fwmigrate_update_status'
const SESSION_STATUS_MAX_AGE_MS = 6 * 60 * 60 * 1000

export function UpdateChecker({ collapsed = false }: { collapsed?: boolean }) {
  const [info, setInfo] = useState<UpdateCheckResponse | null>(() => {
    try {
      const raw = typeof sessionStorage !== 'undefined' ? sessionStorage.getItem(SESSION_STATUS_KEY) : null
      if (!raw) return null
      const cached = JSON.parse(raw) as { savedAt?: unknown; data?: unknown }
      if (typeof cached.savedAt !== 'number' || Date.now() - cached.savedAt > SESSION_STATUS_MAX_AGE_MS || cached.savedAt > Date.now()) return null
      const data = cached.data as UpdateCheckResponse | undefined
      if (!data || !['cloud', 'desktop', 'source'].includes(data.mode) || typeof data.checked !== 'boolean'
        || typeof data.current_version !== 'string' || !data.current_version.trim()
        || typeof data.update_available !== 'boolean' || typeof data.can_auto_install !== 'boolean'
        || (data.update_available && (typeof data.latest_version !== 'string' || !data.latest_version.trim()))) return null
      const desktop = getDesktopApi()
      if (desktop?.app_version && desktop.app_version !== data.current_version) return null
      const nativeUpdaterAvailable = Boolean(desktop?.update_check)
      if ((data.mode === 'desktop') !== nativeUpdaterAvailable) return null
      return data
    } catch {
      return null
    }
  })
  const [checking, setChecking] = useState(false)
  const [checkError, setCheckError] = useState<string | null>(null)
  const [installing, setInstalling] = useState(false)
  const [statusLabel, setStatusLabel] = useState<string | null>(null)
  const [installMessage, setInstallMessage] = useState<string | null>(null)
  const [installError, setInstallError] = useState<string | null>(null)
  const [stagedAttemptId, setStagedAttemptId] = useState<string | null>(null)
  const [downloadProgress, setDownloadProgress] = useState<{ state: string; received: number; total: number; message?: string } | null>(null)
  const mounted = useRef(true)
  const checkingRef = useRef(false)
  const autoCheckStartedRef = useRef(false)
  const statusTimerRef = useRef<number | null>(null)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      if (statusTimerRef.current !== null) window.clearTimeout(statusTimerRef.current)
    }
  }, [])

  useEffect(() => {
    const onNativeEvent = (event: Event) => {
      const detail = (event as CustomEvent<{ name?: string; payload?: { state?: string; received?: number; total?: number; message?: string } }>).detail
      if (detail?.name !== 'update_progress' || !detail.payload) return
      setDownloadProgress({
        state: detail.payload.state || '',
        received: Number(detail.payload.received) || 0,
        total: Number(detail.payload.total) || 0,
        message: detail.payload.message,
      })
    }
    window.addEventListener('fw-native-event', onNativeEvent)
    return () => window.removeEventListener('fw-native-event', onNativeEvent)
  }, [])

  const triggerInstall = useCallback(async (data: UpdateCheckResponse) => {
    if (!mounted.current) return
    const latest = data.latest_version || ''
    setInstalling(true)
    setInstallError(null)
    const isGitPull = data.install_method === 'git_pull'
    setInstallMessage(isGitPull ? `Updating to v${latest} via git pull…` : `Downloading update v${latest}…`)
    try {
      const nativeApi = getDesktopApi()
      if (!stagedAttemptId && nativeApi?.update_download) {
        setDownloadProgress({ state: 'downloading', received: 0, total: 0 })
        const staged = await nativeApi.update_download()
        if (!mounted.current) return
        if (!staged?.ok || !staged.staged || !staged.attempt_id) {
          throw new Error(staged?.error || 'The native updater could not stage this release.')
        }
        setStagedAttemptId(staged.attempt_id)
        setDownloadProgress({ state: 'ready', received: 0, total: 0 })
        setInstallMessage(staged.message || `Update v${latest} is verified and ready to install.`)
        return
      }
      if (stagedAttemptId) {
        let admissionClosed = false
        try {
          const drain = await fetch('/api/update/prepare-shutdown', { method: 'POST' })
          const drainResult = (await drain.json()) as { success?: boolean; error?: string }
          if (!drain.ok || !drainResult.success) {
            throw new Error(drainResult.error || `Could not prepare update (${drain.status})`)
          }
          admissionClosed = true
          const bridge = typeof window !== 'undefined' ? window.pywebview?.api : undefined
          if (!bridge?.install_update) throw new Error('Native update handoff is unavailable. The verified update remains staged; retry from the desktop app.')
          const handoff = await bridge.install_update(stagedAttemptId)
          if (!mounted.current) return
          if (!handoff?.ok) throw new Error(handoff?.error || 'Native update handoff failed. The app is still running.')
          setStagedAttemptId(null)
          setInstallMessage(handoff.message || `Installing v${latest}…`)
        } catch (error) {
          if (admissionClosed) {
            await fetch('/api/update/cancel-shutdown', { method: 'POST' }).catch(() => undefined)
          }
          throw error
        }
        return
      }
      const res = await fetch('/api/update/install', { method: 'POST' })
      const payload = (await res.json()) as { ok?: boolean; message?: string; error?: string; staged?: boolean; attempt_id?: string }
      if (!mounted.current) return
      if (!res.ok || payload.ok === false) {
        setInstallError(payload.error || `Update failed (${res.status})`)
        setInstallMessage(null)
      } else if (payload.staged && payload.attempt_id) {
        setStagedAttemptId(payload.attempt_id)
        setInstallMessage(payload.message || `Update v${latest} is ready. Install when you are ready.`)
      } else {
        setInstallMessage(payload.message || `Updated to v${latest}.`)
      }
    } catch (err) {
      if (!mounted.current) return
      setInstallError(err instanceof Error ? err.message : 'Network error during update')
      setInstallMessage(null)
    } finally {
      if (mounted.current) setInstalling(false)
    }
  }, [stagedAttemptId])

  const runCheck = useCallback(async (manual: boolean) => {
    if (!mounted.current || installing || checkingRef.current) return
    checkingRef.current = true
    if (manual) {
      setChecking(true)
      setStatusLabel('Checking...')
      setInstallError(null)
      setCheckError(null)
    }
    try {
      const nativeApi = getDesktopApi()
      let data: UpdateCheckResponse
      if (nativeApi?.update_check) {
        data = await nativeApi.update_check()
      } else {
        const res = await fetch('/api/update/check')
        if (!res.ok) {
          if (mounted.current) {
            if (manual) setStatusLabel('Check failed')
            setCheckError(`Update check failed (HTTP ${res.status}).`)
          }
          return
        }
        data = (await res.json()) as UpdateCheckResponse
      }
      if (!mounted.current) return
      setInfo(data)
      setCheckError(data.error || (data.checked ? null : 'Update status could not be checked.'))
      try {
        if (typeof sessionStorage !== 'undefined') {
          sessionStorage.setItem(SESSION_STATUS_KEY, JSON.stringify({ savedAt: Date.now(), data }))
        }
      } catch {
        // Ignore sessionStorage errors.
      }

      if (data.mode === 'cloud') return

      if (data.update_available) {
        const latest = data.latest_version || ''
        setStatusLabel(`v${latest} new!`)
      } else if (manual) {
        setStatusLabel(data.checked ? 'Up to date ✓' : 'Check failed')
        if (statusTimerRef.current !== null) window.clearTimeout(statusTimerRef.current)
        statusTimerRef.current = window.setTimeout(() => {
          statusTimerRef.current = null
          if (mounted.current) setStatusLabel(null)
        }, 3000)
      }
    } catch (error) {
      if (mounted.current) {
        if (manual) setStatusLabel('Check failed')
        setCheckError(error instanceof Error ? error.message : 'Update check failed.')
        if (statusTimerRef.current !== null) window.clearTimeout(statusTimerRef.current)
        statusTimerRef.current = window.setTimeout(() => {
          statusTimerRef.current = null
          if (mounted.current) setStatusLabel(null)
        }, 3000)
      }
    } finally {
      checkingRef.current = false
      if (mounted.current) setChecking(false)
    }
  }, [installing])

  const cancelDownload = useCallback(async () => {
    const api = getDesktopApi()
    try {
      await api?.update_cancel?.()
    } catch {
      // The download worker reports its final state through the bridge call.
    }
  }, [])

  useEffect(() => {
    if (autoCheckStartedRef.current) return
    if (info?.mode === 'cloud') return
    if (info?.update_available) return
    const timer = window.setTimeout(() => {
      autoCheckStartedRef.current = true
      void runCheck(false)
    }, 1200)
    return () => window.clearTimeout(timer)
  }, [info, runCheck])

  if (collapsed || info?.mode === 'cloud') return null

  const version = getDesktopApi()?.app_version || info?.current_version

  return (
    <div className="fw-sidebar-footer">
      <div className="fw-sidebar-version">
        <span>{version ? `v${version}` : ''}</span>
        <button
          type="button"
          className="fw-update-check-link"
          disabled={checking || installing}
          title="Check for a newer version"
          onClick={() => void runCheck(true)}
        >
          {statusLabel || 'Check update'}
        </button>
      </div>
      {checkError && !info?.update_available && (
        <div className="fw-update-error" role="status">{checkError}</div>
      )}
      {info?.update_available && (
        <div className="fw-update-box" role="status">
          <div className="fw-update-title">
            ⬆ {installMessage || `Update v${info.latest_version} available`}
          </div>
          {(installError || checkError) && <div className="fw-update-error">{installError || checkError}</div>}
          {downloadProgress?.message && downloadProgress.message !== installError && (
            <div className="fw-update-message">{downloadProgress.message}</div>
          )}
          {installing && !stagedAttemptId && downloadProgress?.total ? (
            <div className="fw-update-message">
              {Math.min(100, Math.floor((downloadProgress.received / downloadProgress.total) * 100))}% downloaded
            </div>
          ) : null}
          <div className="fw-update-actions">
            {info.can_auto_install ? (
              <button
                type="button"
                className="fw-update-action-btn"
                disabled={installing}
                onClick={() => void triggerInstall(info)}
              >
                {stagedAttemptId ? 'Install Update' : installing ? 'Downloading…' : installError ? 'Retry Update' : 'Download Update'}
              </button>
            ) : info.release_url ? (
              <a
                href={info.release_url}
                target="_blank"
                rel="noopener noreferrer"
                className="fw-update-action-btn"
              >
                Download Release
              </a>
            ) : null}
            {installing && !stagedAttemptId && getDesktopApi()?.update_cancel ? (
              <button type="button" className="fw-update-action-btn" onClick={() => void cancelDownload()}>
                Cancel Download
              </button>
            ) : null}
          </div>
        </div>
      )}
    </div>
  )
}
