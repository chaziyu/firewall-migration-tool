import './styles/primitives.css'
import { ErrorBanner } from './components/common/ErrorBanner'
import { RecoveryBoundary } from './components/common/RecoveryBoundary'
import { BrowserRuntimeNotice } from './platform/BrowserRuntimeNotice'
import { AppLayout } from './components/layout/AppLayout'
import { WorkspaceProvider } from './context/WorkspaceContext'
import { useWorkspace } from './context/useWorkspace'
import { SourceConfiguration } from './features/source/SourceConfiguration'
import { useEffect } from 'react'
import { getDesktopApi } from './platform/desktop/bridge'
import { markStartupMilestone } from './platform/desktop/startupTelemetry.ts'

const landingPage = {
  title: 'Firewall Migration Tool',
  description: 'Inspect and audit firewall configurations and supported archives.',
}

function AppShell() {
  const {
    theme,
    toggleTheme,
    activeMode,
    setActiveMode,
    liveDeviceAccess,
    tsfMaxZipMb,
    maxUploadMb,
    workspaceMeta,
    workspaceActions,
    setWorkspaceActions,
    sidebarSlot,
    setSidebarSlot,
    selectReportSection,
    newWorkspace,
    resetting,
    workspaceError,
    workspaceKey,
    retryCapabilities,
  } = useWorkspace()

  useEffect(() => {
    let sent = false
    let scheduled = false
    let firstFrame = 0
    let secondFrame = 0
    const notify = () => {
      if (sent || scheduled) return
      const api = getDesktopApi()
      if (!api?.app_rendered) return
      scheduled = true
      firstFrame = window.requestAnimationFrame(() => {
        secondFrame = window.requestAnimationFrame(() => {
          const readyApi = getDesktopApi()
          scheduled = false
          if (sent || !readyApi?.app_rendered) return
          sent = true
          markStartupMilestone('first_paint')
          void readyApi.app_rendered()
        })
      })
    }
    notify()
    window.addEventListener('pywebviewready', notify)
    return () => {
      window.removeEventListener('pywebviewready', notify)
      if (firstFrame) window.cancelAnimationFrame(firstFrame)
      if (secondFrame) window.cancelAnimationFrame(secondFrame)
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
      activeMode={activeMode}
      onSelectMode={setActiveMode}
      liveDeviceAccess={liveDeviceAccess}
      onSelectReportSection={selectReportSection}
      onNewWorkspace={() => void newWorkspace()}
      resetting={resetting}
      onToggleTheme={toggleTheme}
    >
      {import.meta.env.VITE_BROWSER_RUNTIME === '1' && <BrowserRuntimeNotice onRestart={retryCapabilities} />}
      {workspaceError && <ErrorBanner message={workspaceError} />}
      {!resetting && (
        <SourceConfiguration
          key={workspaceKey}
          view={activeMode}
          onViewChange={setActiveMode}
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

export default function App() {
  return (
    <RecoveryBoundary>
      <WorkspaceProvider>
        <AppShell />
      </WorkspaceProvider>
    </RecoveryBoundary>
  )
}
