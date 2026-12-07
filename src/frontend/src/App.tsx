import { type ReactNode, useCallback, useEffect, useState } from 'react'
import { clearWorkspace, workspaceExpired } from './storage/workspaceStore'
import { ErrorBanner } from './components/common/ErrorBanner'
import { apiFetch } from './api/client'
import './App.css'
import { AppLayout } from './components/layout/AppLayout'
import type { WorkspaceTopbarActions } from './components/layout/PageHeader'
import type { SidebarWorkspaceMeta, WorkspaceMode } from './components/layout/Sidebar'
import { SourceConfiguration } from './features/source/SourceConfiguration'
import { buildColorTheme, COLOR_STORAGE_KEY, CUSTOM_COLOR_PROPERTIES, normalizeHex } from './styles/themeColor'

const landingPage = {
  title: 'Firewall Migration Tool',
  description: 'Inspect FortiGate and Palo Alto PAN-OS configurations.',
}

export default function App() {
  const [workspace, setWorkspace] = useState(0)
  const [resetting, setResetting] = useState(false)
  const [workspaceError, setWorkspaceError] = useState<string | null>(null)
  const [liveDeviceAccess, setLiveDeviceAccess] = useState(false)
  const [tsfMaxZipMb, setTsfMaxZipMb] = useState(500)
  const [maxUploadMb, setMaxUploadMb] = useState(500)
  const [workspaceMeta, setWorkspaceMeta] = useState<SidebarWorkspaceMeta | null>(null)
  const [workspaceActions, setWorkspaceActions] = useState<WorkspaceTopbarActions | null>(null)
  const [sidebarSlot, setSidebarSlot] = useState<{ content: ReactNode; widthPx?: number | null } | null>(null)
  const [workflowView, setWorkflowView] = useState<WorkspaceMode>('report')
  const [theme, setTheme] = useState<'light' | 'dark'>(() => {
    try { return localStorage.getItem('fwmigrate-theme') === 'dark' ? 'dark' : 'light' }
    catch { return 'light' }
  })

  useEffect(() => {
    const controller = new AbortController()
    apiFetch('/api/capabilities', { signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error('Could not load server capabilities')
        const capabilities = await response.json()
        if (!controller.signal.aborted) {
          setLiveDeviceAccess(capabilities.live_device_access === true)
          if (typeof capabilities.tsf_max_zip_mb === 'number' && capabilities.tsf_max_zip_mb > 0) {
            setTsfMaxZipMb(capabilities.tsf_max_zip_mb)
          }
          if (typeof capabilities.max_upload_mb === 'number' && capabilities.max_upload_mb > 0) {
            setMaxUploadMb(capabilities.max_upload_mb)
          }
        }
      })
      .catch(() => { /* Live device access stays disabled if capabilities are unavailable. */ })
    return () => controller.abort()
  }, [])

  useEffect(() => {
    const root = document.documentElement
    root.dataset.theme = theme
    try { localStorage.setItem('fwmigrate-theme', theme) } catch { /* Theme remains active for this page. */ }
    let savedHex: string | null
    try { savedHex = normalizeHex(localStorage.getItem(COLOR_STORAGE_KEY)) } catch { savedHex = null }
    const properties = savedHex ? buildColorTheme(savedHex, theme) : null
    for (const property of CUSTOM_COLOR_PROPERTIES) {
      if (properties) root.style.setProperty(property, properties[property])
      else root.style.removeProperty(property)
    }
  }, [theme])

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') return
    const onMeta = (event: Event) => {
      const detail = (event as CustomEvent<SidebarWorkspaceMeta | null>).detail
      setWorkspaceMeta(detail ?? null)
    }
    window.addEventListener('fw-workspace-meta', onMeta)
    return () => window.removeEventListener('fw-workspace-meta', onMeta)
  }, [])

  const newWorkspace = useCallback(async () => {
    if (resetting) return
    setResetting(true)
    setWorkspaceError(null)
    setWorkspaceMeta(null)
    setWorkspaceActions(null)
    setSidebarSlot(null)
    setWorkflowView('report')
    try {
      await clearWorkspace()
      void apiFetch('/api/session/reset', { method: 'POST', keepalive: true }).catch(() => { /* Ignore if public mode or offline. */ })
      setWorkspace((value) => value + 1)
    } catch (cause) {
      setWorkspaceError(`Could not clear browser workspace: ${String(cause)}`)
    } finally { setResetting(false) }
  }, [resetting])

  useEffect(() => {
    const webview = (window as unknown as {
      chrome?: {
        webview?: {
          addEventListener?: (type: string, listener: (event: { data?: unknown }) => void) => void
          removeEventListener?: (type: string, listener: (event: { data?: unknown }) => void) => void
        }
      }
    }).chrome?.webview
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
    const timer = window.setInterval(() => { if (workspaceExpired()) void newWorkspace() }, 60_000)
    return () => window.clearInterval(timer)
  }, [newWorkspace])

  const handleSelectReportSection = useCallback((section: string) => {
    if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function') {
      window.dispatchEvent(new CustomEvent('fw-select-report-section', { detail: section }))
    }
  }, [])

  return (
    <AppLayout
      page={landingPage}
      theme={theme}
      defaultCollapsed={false}
      workspaceMeta={workspaceMeta}
      workspaceActions={workspaceActions}
      sidebarContent={sidebarSlot?.content}
      sidebarWidthPx={sidebarSlot?.widthPx ?? null}
      activeMode={workflowView}
      onSelectMode={setWorkflowView}
      liveDeviceAccess={liveDeviceAccess}
      onSelectReportSection={handleSelectReportSection}
      onNewWorkspace={() => void newWorkspace()}
      onToggleTheme={() => setTheme((current) => current === 'light' ? 'dark' : 'light')}
    >
      {workspaceError && <ErrorBanner message={workspaceError} />}
      {!resetting && (
        <SourceConfiguration
          key={workspace}
          view={workflowView}
          onViewChange={setWorkflowView}
          liveDeviceAccess={liveDeviceAccess}
          tsfMaxZipMb={tsfMaxZipMb}
          maxUploadMb={maxUploadMb}
          onWorkspaceActionsChange={setWorkspaceActions}
          onSidebarSlotChange={setSidebarSlot}
        />
      )}
    </AppLayout>
  )
}
