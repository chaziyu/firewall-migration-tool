import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react'
import { apiFetch } from '../api/client'
import { markStartupMilestone } from '../utils/startupTelemetry.js'
import { notifyDesktopBackendReady } from '../utils/desktop'
import {
  getCapabilityRetryDelay,
  MAX_CAPABILITY_RETRIES,
  STARTUP_DEADLINE_MS,
  STARTUP_REQUEST_TIMEOUT_MS,
} from '../utils/startupRetry.js'
import type { WorkspaceTopbarActions } from '../components/layout/PageHeader'
import type { SidebarWorkspaceMeta, WorkspaceMode } from '../components/layout/Sidebar'
import { clearWorkspace, workspaceExpired } from '../storage/workspaceStore'
import {
  buildColorTheme,
  COLOR_STORAGE_KEY,
  CUSTOM_COLOR_PROPERTIES,
  normalizeHex,
} from '../styles/themeColor'
import {
  WorkspaceContext,
  type SidebarSlot,
  type WorkspaceContextValue,
} from './useWorkspace'

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const [workspaceKey, setWorkspaceKey] = useState(0)
  const [resetting, setResetting] = useState(false)
  const [workspaceError, setWorkspaceError] = useState<string | null>(null)
  const [backendStartupState, setBackendStartupState] = useState<'starting' | 'ready' | 'failed'>('starting')
  const [capabilitiesAttempt, setCapabilitiesAttempt] = useState(0)
  const [liveDeviceAccess, setLiveDeviceAccess] = useState(false)
  const [tsfMaxZipMb, setTsfMaxZipMb] = useState(500)
  const [maxUploadMb, setMaxUploadMb] = useState(500)
  const [workspaceMeta, setWorkspaceMeta] = useState<SidebarWorkspaceMeta | null>(null)
  const [workspaceActions, setWorkspaceActions] = useState<WorkspaceTopbarActions | null>(null)
  const [sidebarSlot, setSidebarSlot] = useState<SidebarSlot | null>(null)
  const [activeMode, setActiveMode] = useState<WorkspaceMode>('report')
  const [selectedReportSection, setSelectedReportSection] = useState<{ section: string; seq: number } | null>(null)
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    try {
      return localStorage.getItem('fwmigrate-theme') === 'dark' ? 'dark' : 'light'
    } catch {
      return 'light'
    }
  })

  useEffect(() => {
    const controller = new AbortController()
    const deadline = performance.now() + STARTUP_DEADLINE_MS
    let retryTimer: ReturnType<typeof window.setTimeout> | undefined
    let retryCount = 0
    let active = true

    const loadCapabilities = async () => {
      let requestTimedOut = false
      try {
        const remainingMs = deadline - performance.now()
        if (remainingMs <= 0) throw new Error('Server startup timed out')
        const requestController = new AbortController()
        const abortRequest = () => requestController.abort()
        controller.signal.addEventListener('abort', abortRequest, { once: true })
        const requestTimer = window.setTimeout(() => {
          requestTimedOut = true
          requestController.abort()
        }, Math.min(STARTUP_REQUEST_TIMEOUT_MS, remainingMs))
        let response: Response
        try {
          response = await apiFetch('/api/capabilities', { signal: requestController.signal })
        } finally {
          window.clearTimeout(requestTimer)
          controller.signal.removeEventListener('abort', abortRequest)
        }
        if (response.status === 503) {
          await response.body?.cancel().catch(() => undefined)
          const delay = getCapabilityRetryDelay(
            performance.now(),
            deadline,
            retryCount,
            Number(response.headers.get('Retry-After')),
          )
          if (delay !== null) {
            retryCount += 1
            retryTimer = window.setTimeout(() => void loadCapabilities(), delay)
            return
          }
          throw new Error('Server startup timed out')
        }
        if (!response.ok) throw new Error('Could not load server capabilities')
        const capabilities = await response.json()
        if (!active || controller.signal.aborted) return
        setBackendStartupState('ready')
        markStartupMilestone('capabilities_success')
        notifyDesktopBackendReady()
        setLiveDeviceAccess(capabilities.live_device_access === true)
        if (typeof capabilities.tsf_max_zip_mb === 'number' && capabilities.tsf_max_zip_mb > 0) {
          setTsfMaxZipMb(capabilities.tsf_max_zip_mb)
        }
        if (typeof capabilities.max_upload_mb === 'number' && capabilities.max_upload_mb > 0) {
          setMaxUploadMb(capabilities.max_upload_mb)
        }
      } catch {
        if (!active || controller.signal.aborted) return
        if (requestTimedOut && performance.now() < deadline && retryCount < MAX_CAPABILITY_RETRIES) {
          const delay = getCapabilityRetryDelay(performance.now(), deadline, retryCount, 0)
          if (delay !== null) {
            retryCount += 1
            retryTimer = window.setTimeout(() => void loadCapabilities(), delay)
            return
          }
        }
        setBackendStartupState('failed')
        setLiveDeviceAccess(false)
      }
    }

    void loadCapabilities()
    return () => {
      active = false
      controller.abort()
      if (retryTimer !== undefined) window.clearTimeout(retryTimer)
    }
  }, [capabilitiesAttempt])

  const retryCapabilities = useCallback(() => {
    setBackendStartupState('starting')
    setCapabilitiesAttempt((attempt) => attempt + 1)
  }, [])

  useEffect(() => {
    const root = document.documentElement
    root.dataset.theme = theme
    const colorScheme = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')
    if (colorScheme) colorScheme.content = theme
    try {
      localStorage.setItem('fwmigrate-theme', theme)
    } catch {
      /* Theme remains active for this page. */
    }
    let savedHex: string | null
    try {
      savedHex = normalizeHex(localStorage.getItem(COLOR_STORAGE_KEY))
    } catch {
      savedHex = null
    }
    const properties = savedHex ? buildColorTheme(savedHex, theme) : null
    for (const property of CUSTOM_COLOR_PROPERTIES) {
      if (properties) root.style.setProperty(property, properties[property])
      else root.style.removeProperty(property)
    }
  }, [theme])

  const newWorkspace = useCallback(async () => {
    if (resetting) return
    setResetting(true)
    setWorkspaceError(null)
    setWorkspaceMeta(null)
    setWorkspaceActions(null)
    setSidebarSlot(null)
    setSelectedReportSection(null)
    setActiveMode('report')
    try {
      await clearWorkspace()
      void apiFetch('/api/session/reset', { method: 'POST', keepalive: true }).catch(() => {
        /* Ignore if public mode or offline. */
      })
      setWorkspaceKey((value) => value + 1)
    } catch (cause) {
      setWorkspaceError(`Could not clear browser workspace: ${String(cause)}`)
    } finally {
      setResetting(false)
    }
  }, [resetting])

  useEffect(() => {
    const webview = (
      window as unknown as {
        chrome?: {
          webview?: {
            addEventListener?: (type: string, listener: (event: { data?: unknown }) => void) => void
            removeEventListener?: (type: string, listener: (event: { data?: unknown }) => void) => void
          }
        }
      }
    ).chrome?.webview
    if (!webview?.addEventListener || !webview?.removeEventListener) return
    const onMessage = (event: { data?: unknown }) => {
      if (event?.data === 'reset-workspace') {
        void newWorkspace()
      }
    }
    webview.addEventListener('message', onMessage)
    return () => webview.removeEventListener?.('message', onMessage)
  }, [newWorkspace])

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (workspaceExpired()) void newWorkspace()
    }, 60_000)
    return () => window.clearInterval(timer)
  }, [newWorkspace])

  const selectReportSection = useCallback((section: string) => {
    setSelectedReportSection((current) => ({ section, seq: (current?.seq ?? 0) + 1 }))
  }, [])

  const toggleTheme = useCallback(() => {
    setTheme((current) => (current === 'light' ? 'dark' : 'light'))
  }, [])

  const value = useMemo<WorkspaceContextValue>(
    () => ({
      theme,
      toggleTheme,
      activeMode,
      setActiveMode,
      backendStartupState,
      retryCapabilities,
      liveDeviceAccess,
      tsfMaxZipMb,
      maxUploadMb,
      workspaceMeta,
      setWorkspaceMeta,
      workspaceActions,
      setWorkspaceActions,
      sidebarSlot,
      setSidebarSlot,
      selectedReportSection,
      selectReportSection,
      newWorkspace,
      resetting,
      workspaceError,
      workspaceKey,
    }),
    [
      theme,
      toggleTheme,
      activeMode,
      backendStartupState,
      retryCapabilities,
      liveDeviceAccess,
      tsfMaxZipMb,
      maxUploadMb,
      workspaceMeta,
      workspaceActions,
      sidebarSlot,
      selectedReportSection,
      selectReportSection,
      newWorkspace,
      resetting,
      workspaceError,
      workspaceKey,
    ],
  )

  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>
}
