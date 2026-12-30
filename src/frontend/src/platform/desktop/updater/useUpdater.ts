import { useCallback, useEffect, useRef, useState } from 'react'
import { getDesktopApi } from '../bridge'
import type { DesktopUpdateCheckResult } from '../contracts'

type Release = DesktopUpdateCheckResult
type State =
  | { phase: 'idle' | 'checking' | 'up-to-date'; release?: Release }
  | { phase: 'available'; release: Release; error?: string }
  | { phase: 'downloading'; release: Release; progress: number; message?: string }
  | { phase: 'ready' | 'installing'; release: Release; attemptId: string; message?: string; error?: string }
  | { phase: 'error'; release?: Release; error: string }

const STARTUP_DELAY = 4000

function checkError(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error)
  return /network|timed out|timeout|getaddrinfo|name resolution|connection refused|connection reset|failed to fetch|unable to reach/i.test(message)
    ? 'Unable to reach update server. Try again.'
    : 'Update check failed. Try again.'
}

export function useUpdater() {
  const [state, setState] = useState<State>({ phase: 'idle' })
  const current = useRef<State>(state)
  const mounted = useRef(true)
  const startupTimer = useRef<number | null>(null)
  const manualCheck = useRef(false)

  const transition = useCallback((next: State) => {
    current.current = next
    if (mounted.current) setState(next)
  }, [])

  const check = useCallback(async (manual = true) => {
    if (startupTimer.current !== null) {
      window.clearTimeout(startupTimer.current)
      startupTimer.current = null
    }
    const previous = current.current
    if (previous.phase === 'checking') {
      if (manual) manualCheck.current = true
      return
    }
    if (['downloading', 'ready', 'installing'].includes(previous.phase)) return
    manualCheck.current = manual
    transition({ phase: 'checking', release: previous.release })
    try {
      const api = getDesktopApi()
      if (!api?.update_check) throw new Error('Native updater unavailable')
      const release = await api.update_check()
      if (!release.checked) throw new Error(release.error || 'Update check failed')
      transition(release.update_available ? { phase: 'available', release } : { phase: 'up-to-date', release })
    } catch (error) {
      transition(manualCheck.current ? { phase: 'error', release: previous.release, error: checkError(error) } : previous)
    }
  }, [transition])

  const download = useCallback(async () => {
    const previous = current.current
    if (previous.phase !== 'available' || !previous.release.can_auto_install) return
    const release = previous.release
    transition({ phase: 'downloading', release, progress: 0 })
    try {
      const api = getDesktopApi()
      if (!api?.update_download) throw new Error('Native updater unavailable')
      const result = await api.update_download()
      if (!result.ok || !result.staged || !result.attempt_id) {
        throw new Error(result.error || 'The native updater could not stage this release.')
      }
      transition({ phase: 'ready', release, attemptId: result.attempt_id, message: result.message })
    } catch (error) {
      transition({ phase: 'available', release, error: error instanceof Error ? error.message : 'Update download failed.' })
    }
  }, [transition])

  const cancel = useCallback(async () => {
    if (current.current.phase !== 'downloading') return
    try { await getDesktopApi()?.update_cancel?.() } catch { /* Download reports its terminal result. */ }
  }, [])

  const install = useCallback(async () => {
    const previous = current.current
    if (previous.phase !== 'ready') return
    const { release, attemptId } = previous
    transition({ phase: 'installing', release, attemptId })
    let admissionClosed = false
    try {
      const api = getDesktopApi()
      if (!api?.install_update) throw new Error('Native update handoff is unavailable.')
      const response = await fetch('/api/update/prepare-shutdown', { method: 'POST' })
      const result = await response.json() as { success?: boolean; error?: string }
      if (!response.ok || !result.success) throw new Error(result.error || 'Could not prepare update.')
      admissionClosed = true
      const handoff = await api.install_update(attemptId)
      if (!handoff.ok) throw new Error(handoff.error || 'Native update handoff failed.')
      transition({ phase: 'installing', release, attemptId, message: handoff.message })
    } catch (error) {
      if (admissionClosed) await fetch('/api/update/cancel-shutdown', { method: 'POST' }).catch(() => undefined)
      transition({ phase: 'ready', release, attemptId, error: error instanceof Error ? error.message : 'Update installation failed.' })
    }
  }, [transition])

  useEffect(() => {
    mounted.current = true
    const onProgress = (event: Event) => {
      const detail = (event as CustomEvent<{ name?: string; payload?: { state?: string; received?: number; total?: number; message?: string } }>).detail
      const previous = current.current
      if (detail?.name !== 'update_progress' || !detail.payload || previous.phase !== 'downloading') return
      const { received = 0, total = 0, message } = detail.payload
      transition({ ...previous, progress: total > 0 ? Math.max(0, Math.min(100, Math.floor(received / total * 100))) : previous.progress, message })
    }
    window.addEventListener('fw-native-event', onProgress)
    startupTimer.current = window.setTimeout(() => { startupTimer.current = null; void check(false) }, STARTUP_DELAY)
    return () => {
      mounted.current = false
      if (startupTimer.current !== null) window.clearTimeout(startupTimer.current)
      startupTimer.current = null
      window.removeEventListener('fw-native-event', onProgress)
    }
  }, [check, transition])

  return { state, check, download, cancel, install, version: getDesktopApi()?.app_version || state.release?.current_version, canCancel: Boolean(getDesktopApi()?.update_cancel) }
}
