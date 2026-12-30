import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { apiFetch } from '../api/client'
import runtimeDefaults from '../platform/runtimeDefaults.json'
import { markStartupMilestone } from '../platform/desktop/startupTelemetry.ts'
import { notifyDesktopBackendReady, subscribeToDesktopReset } from '../platform/desktop/lifecycle'
import {
  getCapabilityRetryDelay,
  MAX_CAPABILITY_RETRIES,
  STARTUP_DEADLINE_MS,
  STARTUP_REQUEST_TIMEOUT_MS,
} from '../utils/startupRetry.js'
import type { WorkspaceTopbarActions } from '../components/layout/PageHeader'
import type { SidebarWorkspaceMeta, WorkspaceMode } from '../components/layout/Sidebar'
import { WORKSPACE_MODES } from '../components/layout/workspaceModes'
import { clearWorkspace, workspaceExpired } from '../storage/workspaceStore'
import { resetWorkspaceChat } from '../features/chat/chatApi'
import { preferences, updatePreferences } from '../storage/preferencesStore'
import { useUserPreferences } from '../storage/useUserPreferences'
import {
  buildColorTheme,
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
  const [offlineBackupEnabled, setOfflineBackupEnabled] = useState(runtimeDefaults.offlineBackupEnabled)
  const [tsfEnabled, setTsfEnabled] = useState(runtimeDefaults.tsfEnabled)
  const [checkpointBackupMaxBytes, setCheckpointBackupMaxBytes] = useState(runtimeDefaults.checkpointBackupMaxBytes)
  const [fmcBackupMaxBytes, setFmcBackupMaxBytes] = useState(runtimeDefaults.fmcBackupMaxBytes)
  const browserRuntime = import.meta.env.VITE_BROWSER_RUNTIME === '1'
  const [tsfMaxZipMb, setTsfMaxZipMb] = useState(runtimeDefaults.tsfMaxZipMb)
  const [maxUploadMb, setMaxUploadMb] = useState(runtimeDefaults.maxUploadMb)
  const [workspaceMeta, setWorkspaceMeta] = useState<SidebarWorkspaceMeta | null>(null)
  const [workspaceActions, setWorkspaceActions] = useState<WorkspaceTopbarActions | null>(null)
  const [sidebarSlot, setSidebarSlot] = useState<SidebarSlot | null>(null)
  const [activeMode, setActiveModeState] = useState<WorkspaceMode>('report')
  const setActiveMode = useCallback((mode: WorkspaceMode) => {
    setActiveModeState(WORKSPACE_MODES.some(item => item.id === mode) ? mode : 'report')
  }, [])
  const userPreferences = useUserPreferences()
  const [selectedReportSection, setSelectedReportSection] = useState<{ section: string; seq: number } | null>(null)
  const themeOverriddenRef = useRef(false)
  const [theme, setTheme] = useState<'light' | 'dark'>(() => preferences().theme ?? (
    typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light'
  ))

  useEffect(() => {
    if (!themeOverriddenRef.current && userPreferences.theme) {
      setTheme(userPreferences.theme)
    }
  }, [userPreferences.theme])

  useEffect(() => {
    const controller = new AbortController()
    // The intercepted capability request waits for the worker's ready event.
    const deadline = performance.now() + (browserRuntime ? 185_000 : STARTUP_DEADLINE_MS)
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
        }, browserRuntime ? remainingMs : Math.min(STARTUP_REQUEST_TIMEOUT_MS, remainingMs))
        let response: Response
        try {
          response = await apiFetch('/api/capabilities', { signal: requestController.signal })
        } finally {
          window.clearTimeout(requestTimer)
          controller.signal.removeEventListener('abort', abortRequest)
        }
        if (response.status === 503 && !browserRuntime) {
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
        setOfflineBackupEnabled(capabilities.fmc_backup_enabled === true && capabilities.checkpoint_backup_enabled === true)
        setTsfEnabled(capabilities.tsf_enabled === true)
        if (typeof capabilities.checkpoint_backup_max_bytes === 'number') setCheckpointBackupMaxBytes(capabilities.checkpoint_backup_max_bytes)
        if (typeof capabilities.fmc_backup_max_bytes === 'number') setFmcBackupMaxBytes(capabilities.fmc_backup_max_bytes)
        if (typeof capabilities.tsf_max_zip_mb === 'number' && capabilities.tsf_max_zip_mb > 0) {
          setTsfMaxZipMb(capabilities.tsf_max_zip_mb)
        }
        if (typeof capabilities.max_upload_mb === 'number' && capabilities.max_upload_mb > 0) {
          setMaxUploadMb(capabilities.max_upload_mb)
        }
      } catch {
        if (!active || controller.signal.aborted) return
        if (!browserRuntime && requestTimedOut && performance.now() < deadline && retryCount < MAX_CAPABILITY_RETRIES) {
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
  }, [capabilitiesAttempt, browserRuntime])

  const retryCapabilities = useCallback(() => {
    // Restart only the local engine, not the tab or its React workspace.
    if (browserRuntime) {
      const resetWorker = (globalThis as { fwmigrateResetBrowserWorker?: () => boolean }).fwmigrateResetBrowserWorker
      if (!resetWorker?.()) return
    }
    setBackendStartupState('starting')
    setCapabilitiesAttempt((attempt) => attempt + 1)
  }, [browserRuntime])

  useEffect(() => {
    const root = document.documentElement
    root.dataset.theme = theme
    const colorScheme = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]')
    if (colorScheme) colorScheme.content = theme
    const themeColor = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]')
    if (themeColor) themeColor.content = theme === 'dark' ? '#0f172a' : '#ffffff'
    const savedHex = normalizeHex(userPreferences.theme_color)
    const properties = savedHex ? buildColorTheme(savedHex, theme) : null
    for (const property of CUSTOM_COLOR_PROPERTIES) {
      if (properties) root.style.setProperty(property, properties[property])
      else root.style.removeProperty(property)
    }
  }, [theme, userPreferences.theme_color])

  const resettingRef = useRef(false)
  const newWorkspace = useCallback(async () => {
    if (resettingRef.current) return
    resettingRef.current = true
    setResetting(true)
    setWorkspaceError(null)
    setWorkspaceMeta(null)
    setWorkspaceActions(null)
    setSidebarSlot(null)
    setSelectedReportSection(null)
    setActiveMode('report')
    try {
      await clearWorkspace()
      void resetWorkspaceChat()
      if (browserRuntime) {
        const resetWorker = (globalThis as { fwmigrateResetBrowserWorker?: () => boolean }).fwmigrateResetBrowserWorker
        resetWorker?.()
      } else {
        void apiFetch('/api/session/reset', { method: 'POST', keepalive: true }).catch(() => {
          /* Ignore if public mode or offline. */
        })
      }
      setWorkspaceKey((value) => value + 1)
    } catch (cause) {
      setWorkspaceError(`Could not clear browser workspace: ${String(cause)}`)
    } finally {
      resettingRef.current = false
      setResetting(false)
    }
  }, [browserRuntime, setActiveMode])

  useEffect(() => subscribeToDesktopReset(() => {
    void newWorkspace()
  }), [newWorkspace])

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
    themeOverriddenRef.current = true
    setTheme((current) => {
      const next = current === 'light' ? 'dark' : 'light'
      void updatePreferences({ theme: next })
      return next
    })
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
      offlineBackupEnabled,
      tsfEnabled,
      checkpointBackupMaxBytes,
      fmcBackupMaxBytes,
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
      setActiveMode,
      backendStartupState,
      retryCapabilities,
      liveDeviceAccess,
      offlineBackupEnabled,
      tsfEnabled,
      checkpointBackupMaxBytes,
      fmcBackupMaxBytes,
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
