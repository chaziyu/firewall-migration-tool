import { useState, type ReactNode } from 'react'
import { PageHeader, type WorkspaceTopbarActions } from './PageHeader'
import { Sidebar, type SidebarWorkspaceMeta, type WorkspaceMode } from './Sidebar'

export function AppLayout({
  children,
  page,
  theme,
  onNewWorkspace,
  onToggleTheme,
  defaultCollapsed = true,
  workspaceMeta,
  workspaceActions,
  onSelectReportSection,
  sidebarContent,
  sidebarWidthPx,
  activeMode,
  onSelectMode,
  liveDeviceAccess,
}: {
  children: ReactNode
  page: { title: string; description: string }
  theme: 'light' | 'dark'
  onNewWorkspace: () => void
  onToggleTheme: () => void
  defaultCollapsed?: boolean
  workspaceMeta?: SidebarWorkspaceMeta | null
  workspaceActions?: WorkspaceTopbarActions | null
  onSelectReportSection?: (section: string) => void
  sidebarContent?: ReactNode
  sidebarWidthPx?: number | null
  activeMode?: WorkspaceMode
  onSelectMode?: (mode: WorkspaceMode) => void
  liveDeviceAccess?: boolean
}) {
  const [collapsed, setCollapsed] = useState(defaultCollapsed)
  const [mobileOpen, setMobileOpen] = useState(false)
  const showSidebar = Boolean(workspaceMeta || onSelectMode)

  return (
    <div className="app-layout fw-shell">
      {showSidebar && (
        <Sidebar
          collapsed={collapsed}
          onToggleCollapse={() => setCollapsed((current) => !current)}
          mobileOpen={mobileOpen}
          onClose={() => setMobileOpen(false)}
          workspaceMeta={workspaceMeta}
          onSelectReportSection={onSelectReportSection}
          onNewWorkspace={onNewWorkspace}
          sidebarContent={sidebarContent}
          sidebarWidthPx={sidebarWidthPx}
          activeMode={activeMode}
          onSelectMode={onSelectMode}
          liveDeviceAccess={liveDeviceAccess}
          theme={theme}
          onToggleTheme={onToggleTheme}
        />
      )}
      <main className="app-content fw-main">
        <PageHeader
          page={page}
          hasSidebar={showSidebar}
          onMenuClick={showSidebar ? () => setMobileOpen(true) : undefined}
          workspaceMeta={workspaceMeta}
          workspaceActions={workspaceActions}
        />
        {children}
      </main>
    </div>
  )
}
