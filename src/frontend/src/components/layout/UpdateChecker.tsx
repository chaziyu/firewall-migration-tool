import { useCallback, useEffect, useRef, useState } from 'react'
import { getDesktopApi } from '../../platform/desktop/bridge'
import './UpdateChecker.css'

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
  error_code?: string
}

const SESSION_STATUS_KEY = 'fwmigrate_update_status'
const SESSION_STATUS_MAX_AGE_MS = 6 * 60 * 60 * 1000
const AUTO_CHECK_DELAY_MS = 4000
const AUTO_RETRY_DELAY_MS = 3000

function checkFailure(message: string, code?: string) {
  const transient = code === 'network_unavailable'
    || /getaddrinfo failed|name resolution|timed out|failed to fetch|networkerror|network error|connection refused|connection reset|windows error (12002|12007|12029|12030|12031)\b/i.test(message)
  return { transient, message: transient ? 'Unable to reach update server. Try again.' : 'Update check failed. Try again.' }
}

export function UpdateChecker({ collapsed = false }: { collapsed?: boolean }) {
  const [info, setInfo] = useState<UpdateCheckResponse | null>(() => {
    try {
      const raw = typeof sessionStorage !== 'undefined' ? sessionStorage.getItem(SESSION_STATUS_KEY) : null
      if (!raw) return null
      const cached = JSON.parse(raw) as { savedAt?: unknown; data?: unknown }
      if (typeof cached.savedAt !== 'number' || Date.now() - cached.savedAt > SESSION_STATUS_MAX_AGE_MS || cached.savedAt > Date.now()) return null
      const data = cached.data as UpdateCheckResponse | undefined
      if (!data || !['cloud', 'desktop', 'source'].includes(data.mode) || data.checked !== true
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
  const autoTimerRef = useRef<number | null>(null)
  const retryTimerRef = useRef<number | null>(null)
  const manualRequestedRef = useRef(false)
  const statusTimerRef = useRef<number | null>(null)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      if (statusTimerRef.current !== null) window.clearTimeout(statusTimerRef.current)
      if (autoTimerRef.current !== null) window.clearTimeout(autoTimerRef.current)
      if (retryTimerRef.current !== null) window.clearTimeout(retryTimerRef.current)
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

  const runCheck = useCallback(async function check(manual: boolean, retried = false) {
    if (!mounted.current || installing) return
    if (manual) {
      autoCheckStartedRef.current = true
      if (autoTimerRef.current !== null) {
        window.clearTimeout?.(autoTimerRef.current)
        autoTimerRef.current = null
      }
      if (retryTimerRef.current !== null) {
        window.clearTimeout?.(retryTimerRef.current)
        retryTimerRef.current = null
      }
      manualRequestedRef.current = true
      if (statusTimerRef.current !== null) {
        window.clearTimeout?.(statusTimerRef.current)
        statusTimerRef.current = null
      }
      setChecking(true)
      setStatusLabel('Checking...')
      setInstallError(null)
      setCheckError(null)
    }
    // A manual click during a background request joins that request instead
    // of starting another network call; its result is shown immediately.
    if (checkingRef.current) return
    checkingRef.current = true

    function finishManual(label: string) {
      setStatusLabel(label)
      if (statusTimerRef.current !== null) window.clearTimeout?.(statusTimerRef.current)
      statusTimerRef.current = window.setTimeout(() => {
        statusTimerRef.current = null
        if (mounted.current) setStatusLabel(null)
      }, 3000)
    }

    function failed(message: string, code?: string) {
      const failure = checkFailure(message, code)
      if (manualRequestedRef.current) {
        setCheckError(failure.message)
        finishManual('Check failed')
      } else if (failure.transient && !retried) {
        retryTimerRef.current = window.setTimeout(() => {
          retryTimerRef.current = null
          if (mounted.current) void check(false, true)
        }, AUTO_RETRY_DELAY_MS)
      }
      // Background failures do not replace a previously verified status.
    }

    try {
      const nativeApi = getDesktopApi()
      let data: UpdateCheckResponse
      if (nativeApi?.update_check) {
        data = await nativeApi.update_check()
      } else {
        const res = await fetch('/api/update/check')
        if (!res.ok) {
          if (mounted.current) failed(`HTTP ${res.status}`, [502, 503, 504].includes(res.status) ? 'network_unavailable' : undefined)
          return
        }
        data = (await res.json()) as UpdateCheckResponse
      }
      if (!mounted.current) return
      if (!data.checked) {
        // Preserve the installed version even if the first check fails, but
        // never retain the raw error or cache an unsuccessful check.
        setInfo(previous => previous?.checked ? previous : {
          ...data, error: undefined, error_code: undefined, update_available: false, can_auto_install: false,
        })
        failed(data.error || '', data.error_code)
        return
      }
      setInfo(data)
      setCheckError(data.error || null)
      try {
        if (typeof sessionStorage !== 'undefined') {
          sessionStorage.setItem(SESSION_STATUS_KEY, JSON.stringify({ savedAt: Date.now(), data }))
        }
      } catch {
        // Ignore sessionStorage errors.
      }

      if (data.mode === 'cloud') return
      if (data.update_available) {
        setStatusLabel(`v${data.latest_version || ''} new!`)
      } else if (manualRequestedRef.current) {
        finishManual('Up to date ✓')
      } else {
        setStatusLabel(null)
      }
    } catch (error) {
      if (mounted.current) failed(error instanceof Error ? error.message : '')
    } finally {
      checkingRef.current = false
      manualRequestedRef.current = false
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
      autoTimerRef.current = null
      if (autoCheckStartedRef.current) return
      autoCheckStartedRef.current = true
      void runCheck(false)
    }, AUTO_CHECK_DELAY_MS)
    autoTimerRef.current = timer
    return () => {
      window.clearTimeout?.(timer)
      if (autoTimerRef.current === timer) autoTimerRef.current = null
    }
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
