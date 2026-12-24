import { useEffect, useId, useRef, useState, type Ref } from 'react'
import { Button } from '../common/Button'
import type { SidebarWorkspaceMeta } from './Sidebar'
import styles from './Sidebar.module.css'

export type WorkspaceTopbarActions = {
  canSearch: boolean
  canExport?: boolean
  excelProfile: 'fast' | 'full'
  exporting: boolean
  chatOpen?: boolean
  chatStatus?: 'idle' | 'processing' | 'unread'
  onToggleChat?: () => void
  onOpenSearch: () => void
  onExcelProfileChange: (profile: 'fast' | 'full') => void
  onExportExcel: () => void
  onSelectFmcBackup?: () => void
}

export function PageHeader({
  page,
  hasSidebar = false,
  onMenuClick,
  workspaceMeta,
  workspaceActions,
  toolHeaderRef,
}: {
  page: { title: string; description: string }
  hasSidebar?: boolean
  onMenuClick?: () => void
  workspaceMeta?: SidebarWorkspaceMeta | null
  workspaceActions?: WorkspaceTopbarActions | null
  toolHeaderRef?: Ref<HTMLDivElement>
}) {
  const [excelMenuOpen, setExcelMenuOpen] = useState(false)
  const excelMenuRef = useRef<HTMLDivElement>(null)
  const excelTriggerRef = useRef<HTMLButtonElement>(null)
  const excelMenuId = useId()

  useEffect(() => {
    if (!excelMenuOpen) return
    const closeOutside = (event: PointerEvent) => {
      if (event.target instanceof Node && !excelMenuRef.current?.contains(event.target)) setExcelMenuOpen(false)
    }
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setExcelMenuOpen(false)
        excelTriggerRef.current?.focus()
      }
    }
    const wide = window.matchMedia('(max-width: 600px)')
    const closeOnResize = () => { if (!wide.matches) setExcelMenuOpen(false) }
    document.addEventListener('pointerdown', closeOutside)
    document.addEventListener('keydown', closeOnEscape)
    wide.addEventListener('change', closeOnResize)
    return () => {
      document.removeEventListener('pointerdown', closeOutside)
      document.removeEventListener('keydown', closeOnEscape)
      wide.removeEventListener('change', closeOnResize)
    }
  }, [excelMenuOpen])

  return (
    <header className="page-header fw-workspace-bar">
      <div className="page-header-leading">
        {onMenuClick && (
          <Button
            variant="secondary"
            className="sidebar-toggle sidebar-menu-toggle"
            type="button"
            aria-label="Open navigation menu"
            title="Open navigation menu"
            onClick={onMenuClick}
          >
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </Button>
        )}
        <div className="fw-crumb-wrap">
          {workspaceMeta ? (
            <div className="fw-workspace-crumb" aria-label="Active workspace">
              <h1 className="fw-crumb-section">{workspaceMeta.activeSection || 'Overview'}</h1>
              {workspaceMeta.filename && (
                <span className="fw-workspace-file" title={workspaceMeta.filename}>
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    <path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10zM13 3v7h7M8 14h8M8 17h6" />
                  </svg>
                  <span className="fw-workspace-file-name">{workspaceMeta.filename}</span>
                </span>
              )}
              {workspaceActions?.onSelectFmcBackup && (
                <Button type="button" variant="secondary" size="compact" onClick={workspaceActions.onSelectFmcBackup}>Select another firewall</Button>
              )}
            </div>
          ) : !hasSidebar ? (
            <div className={styles.landingBrand}>
              <span className={styles.landingBrandMark} aria-hidden="true">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round">
                  <path d="M4 7h16m-4-4 4 4-4 4M20 17H4m4 4-4-4 4-4" />
                </svg>
              </span>
              <h1>{page.title}</h1>
            </div>
          ) : (
            <h1 className="fw-crumb-section">{page.title}</h1>
          )}
        </div>
      </div>

      <div className="page-header-actions fw-topbar-actions">
        {toolHeaderRef && <div className="fw-tool-header-slot" ref={toolHeaderRef} />}
        {workspaceMeta && workspaceActions && (
          <>
            {workspaceActions.canSearch && (
              <Button
                variant="secondary"
                className="fw-topbar-btn fw-qs-trigger"
                type="button"
                aria-label="Search"
                title="Global Quick Search (Ctrl+K)"
                onClick={workspaceActions.onOpenSearch}
              >
                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <circle cx="11" cy="11" r="7" />
                  <path d="m20 20-3.5-3.5" />
                </svg>
                <span>Search</span>
                <kbd className="fw-kbd">Ctrl+K</kbd>
              </Button>
            )}
            {workspaceActions.canExport !== false && <div className="fw-topbar-excel-group" ref={excelMenuRef} data-open={excelMenuOpen}>
              <button
                ref={excelTriggerRef}
                type="button"
                className="secondary-button fw-topbar-btn fw-mobile-excel-trigger"
                aria-label="Excel export options"
                aria-expanded={excelMenuOpen}
                aria-controls={excelMenuId}
                aria-busy={workspaceActions.exporting}
                disabled={workspaceActions.exporting}
                onClick={() => setExcelMenuOpen(open => !open)}
              >
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M12 4v11m0 0-4-4m4 4 4-4M4 17v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2" />
                </svg>
              </button>
              <div className="fw-topbar-excel-controls" id={excelMenuId}>
              <select
                aria-label="Excel export profile"
                className="fw-topbar-profile-select"
                value={workspaceActions.excelProfile}
                disabled={workspaceActions.exporting}
                onChange={(event) => workspaceActions.onExcelProfileChange(event.target.value as 'fast' | 'full')}
              >
                <option value="fast">FAST</option>
                <option value="full">FULL</option>
              </select>
              <Button
                variant="secondary"
                className="fw-topbar-btn fw-topbar-excel-btn"
                type="button"
                disabled={workspaceActions.exporting}
                aria-busy={workspaceActions.exporting}
                title="Export extracted configuration to Excel (.xlsx)"
                onClick={() => {
                  setExcelMenuOpen(false)
                  workspaceActions.onExportExcel()
                }}
              >
                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M12 4v11m0 0-4-4m4 4 4-4M4 17v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2" />
                </svg>
                <span>{workspaceActions.exporting ? 'Exporting…' : 'Excel'}</span>
              </Button>
              </div>
            </div>}
          </>
        )}
            {workspaceActions?.onToggleChat && (
              <Button
                variant="secondary"
                className={`fw-topbar-btn fw-topbar-chat${import.meta.env.VITE_BROWSER_RUNTIME === '1' ? ' fw-topbar-static-chat' : ''}${workspaceActions.chatOpen ? ' active' : ''}`}
                type="button"
                aria-expanded={Boolean(workspaceActions.chatOpen)}
                aria-label={workspaceActions.chatStatus === 'processing' ? 'Ask AI — request processing' : workspaceActions.chatStatus === 'unread' ? 'Ask AI — new response' : 'Ask AI about the current workspace'}
                title={workspaceActions.chatStatus === 'processing' ? 'AI is processing a request' : workspaceActions.chatStatus === 'unread' ? 'New AI response available' : 'Firewall AI Assistant'}
                onClick={workspaceActions.onToggleChat}
              >
                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
                </svg>
                <span>Ask AI</span>
                {workspaceActions.chatStatus === 'processing' && <span className="fw-ai-status-spinner" aria-hidden="true" />}
                {workspaceActions.chatStatus === 'unread' && <span className="fw-ai-status-dot" aria-hidden="true" />}
              </Button>
            )}
      </div>
      {workspaceMeta?.filename && (
        <div className="fw-mobile-workspace-file" title={workspaceMeta.filename}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10zM13 3v7h7M8 14h8M8 17h6" />
          </svg>
          <span className="fw-workspace-file-name">{workspaceMeta.filename}</span>
        </div>
      )}
    </header>
  )
}
