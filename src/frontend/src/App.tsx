import './App.css'
import { ErrorBanner } from './components/common/ErrorBanner'
import { AppLayout } from './components/layout/AppLayout'
import { WorkspaceProvider } from './context/WorkspaceContext'
import { useWorkspace } from './context/useWorkspace'
import { SourceConfiguration } from './features/source/SourceConfiguration'

const landingPage = {
  title: 'Firewall Migration Tool',
  description: 'Inspect FortiGate and Palo Alto PAN-OS configurations.',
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
  } = useWorkspace()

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
    <WorkspaceProvider>
      <AppShell />
    </WorkspaceProvider>
  )
}
