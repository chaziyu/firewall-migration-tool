import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Button } from '../common/Button'
import { closeDialogWithTransition } from '../../utils/dialogTransitions'
import { PageHeader, type WorkspaceTopbarActions } from './PageHeader'
import { Sidebar, type SidebarWorkspaceMeta, type WorkspaceMode } from './Sidebar'
import { WORKSPACE_MODES } from './workspaceModes'
import { ToolHeaderContext } from './toolHeaderContext'
import styles from './AppLayout.module.css'
import { observeWorkspaceViewport } from './workspaceViewport'

export function AppLayout({
  children,
  page,
  theme,
  onNewWorkspace,
  resetting,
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
  resetting: boolean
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
  useEffect(() => {
    if (!mobileOpen) return
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMobileOpen(false)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [mobileOpen])
  const resetDialog = useRef<HTMLDialogElement>(null)
  const mainRef = useRef<HTMLElement>(null)
  useEffect(() => mainRef.current ? observeWorkspaceViewport(mainRef.current) : undefined, [])
  const [toolHeaderHost, setToolHeaderHost] = useState<HTMLDivElement | null>(null)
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
          onNewWorkspace={() => resetDialog.current?.showModal()}
          sidebarContent={sidebarContent}
          sidebarWidthPx={sidebarWidthPx}
          activeMode={activeMode}
          onSelectMode={onSelectMode}
          liveDeviceAccess={liveDeviceAccess}
          theme={theme}
          onToggleTheme={onToggleTheme}
        />
      )}
      <main ref={mainRef} className="app-content fw-main">
        <PageHeader
          page={showSidebar && !workspaceMeta ? { ...page, title: WORKSPACE_MODES.find(mode => mode.id === (activeMode ?? 'report'))?.label ?? page.title } : page}
          hasSidebar={showSidebar}
          onMenuClick={showSidebar ? () => setMobileOpen(true) : undefined}
          workspaceMeta={workspaceMeta}
          workspaceActions={workspaceActions}
          toolHeaderRef={setToolHeaderHost}
        />
        <ToolHeaderContext.Provider value={toolHeaderHost}>{children}</ToolHeaderContext.Provider>
      </main>
      <dialog
        ref={resetDialog}
        className={`${styles.resetDialog} fw-dialog-transition`}
        aria-labelledby="workspace-reset-title"
        aria-describedby="workspace-reset-description"
        onCancel={(event) => {
          event.preventDefault()
          if (resetDialog.current) void closeDialogWithTransition(resetDialog.current)
        }}
      >
        <h2 id="workspace-reset-title">Load a new configuration?</h2>
        <p id="workspace-reset-description">This will clear the current session in this window.</p>
        <div className={`action-row ${styles.dialogActions}`}>
          <Button
            type="button"
            variant="secondary"
            onClick={() => {
              if (resetDialog.current) void closeDialogWithTransition(resetDialog.current)
            }}
          >
            Cancel
          </Button>
          <Button
            type="button"
            disabled={resetting || !workspaceMeta}
            onClick={() => {
              if (resetDialog.current) void closeDialogWithTransition(resetDialog.current)
              setMobileOpen(false)
              onNewWorkspace()
            }}
          >
            Load new config
          </Button>
        </div>
      </dialog>
    </div>
  )
}
