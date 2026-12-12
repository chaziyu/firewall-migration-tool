import { useCallback, useEffect, useRef, useState } from 'react'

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

export function UpdateChecker({ collapsed = false }: { collapsed?: boolean }) {
  const [info, setInfo] = useState<UpdateCheckResponse | null>(() => {
    try {
      const raw = typeof sessionStorage !== 'undefined' ? sessionStorage.getItem(SESSION_STATUS_KEY) : null
      return raw ? (JSON.parse(raw) as UpdateCheckResponse) : null
    } catch {
      return null
    }
  })
  const [checking, setChecking] = useState(false)
  const [installing, setInstalling] = useState(false)
  const [statusLabel, setStatusLabel] = useState<string | null>(null)
  const [installMessage, setInstallMessage] = useState<string | null>(null)
  const [installError, setInstallError] = useState<string | null>(null)
  const [stagedAttemptId, setStagedAttemptId] = useState<string | null>(null)
  const mounted = useRef(true)

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  const triggerInstall = useCallback(async (data: UpdateCheckResponse) => {
    if (!mounted.current) return
    const latest = data.latest_version || ''
    setInstalling(true)
    setInstallError(null)
    const isGitPull = data.install_method === 'git_pull'
    setInstallMessage(isGitPull ? `Updating to v${latest} via git pull…` : `Downloading update v${latest}…`)
    try {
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
    if (!mounted.current) return
    if (manual) {
      setChecking(true)
      setStatusLabel('Checking...')
      setInstallError(null)
    }
    try {
      const res = await fetch('/api/update/check')
      if (!res.ok) {
        if (manual && mounted.current) setStatusLabel('Offline')
        return
      }
      const data = (await res.json()) as UpdateCheckResponse
      if (!mounted.current) return
      setInfo(data)
      try {
        if (typeof sessionStorage !== 'undefined') {
          sessionStorage.setItem(SESSION_STATUS_KEY, JSON.stringify(data))
        }
      } catch {
        // Ignore sessionStorage errors.
      }

      if (data.mode === 'cloud') return

      if (data.update_available) {
        const latest = data.latest_version || ''
        setStatusLabel(`v${latest} new!`)
      } else if (manual) {
        setStatusLabel(data.checked ? 'Up to date ✓' : 'Offline')
        window.setTimeout(() => {
          if (mounted.current) setStatusLabel(null)
        }, 3000)
      }
    } catch {
      if (manual && mounted.current) {
        setStatusLabel('Offline')
        window.setTimeout(() => {
          if (mounted.current) setStatusLabel(null)
        }, 3000)
      }
    } finally {
      if (mounted.current) setChecking(false)
    }
  }, [])

  const didInit = useRef(false)

  useEffect(() => {
    if (didInit.current) return
    didInit.current = true
    if (info?.mode === 'cloud') return
    if (info?.update_available) return
    const timer = window.setTimeout(() => {
      void runCheck(false)
    }, 1200)
    return () => window.clearTimeout(timer)
  }, [info, runCheck])

  if (collapsed || info?.mode === 'cloud') return null

  const versionText = `v${info?.current_version || '0.0.12'}`

  return (
    <div className="fw-sidebar-footer">
      <div className="fw-sidebar-version">
        <span>{versionText}</span>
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
      {info?.update_available && (
        <div className="fw-update-box" role="status">
          <div className="fw-update-title">
            ⬆ {installMessage || `Update v${info.latest_version} available`}
          </div>
          {installError && <div className="fw-update-error">{installError}</div>}
          <div className="fw-update-actions">
            {info.can_auto_install ? (
              <button
                type="button"
                className="fw-update-action-btn"
                disabled={installing}
                onClick={() => void triggerInstall(info)}
              >
                {stagedAttemptId ? 'Install Update' : installError ? 'Retry Update' : 'Download Update'}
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
          </div>
        </div>
      )}
    </div>
  )
}
