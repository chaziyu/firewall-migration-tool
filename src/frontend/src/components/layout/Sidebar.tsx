import { lazy, Suspense, useEffect, useState, type ReactNode } from 'react'
import { getDesktopApi } from '../../platform/desktop/bridge'
import { Button } from '../common/Button'
import { BrandMark } from './BrandMark'
import { ThemeColorPicker } from './ThemeColorPicker'
import { ZoomControl } from './ZoomControl'
import styles from './Sidebar.module.css'

const UpdateChecker = lazy(() => import('../../platform/desktop/updater/UpdateChecker').then((m) => ({ default: m.UpdateChecker })))

function DesktopUpdateFooter({ collapsed }: { collapsed: boolean }) {
  const [available, setAvailable] = useState(() => Boolean(getDesktopApi()?.update_check))
  useEffect(() => {
    const ready = () => setAvailable(Boolean(getDesktopApi()?.update_check))
    window.addEventListener('pywebviewready', ready)
    ready()
    return () => window.removeEventListener('pywebviewready', ready)
  }, [])
  return available ? <Suspense fallback={null}><UpdateChecker collapsed={collapsed} /></Suspense> : null
}

import { WORKSPACE_MODES, type WorkspaceMode } from './workspaceModes'
export type { WorkspaceMode } from './workspaceModes'

export type SidebarReportSection = {
  label: string
  count?: number | null
  tone?: 'danger' | 'warning'
  group?: 'main' | 'debug' | 'migration'
}

const KEEP_ZERO_COUNT_SECTIONS = new Set([
  'Overview',
  'Security Audit',
  'PM Lookup',
  'Convert / Migrate',
  'Portable CLI',
  'Sanitize & Export',
  'Diagnostics & Coverage',
])

export type SidebarWorkspaceMeta = {
  vendorLabel: string
  filename: string
  errors?: number
  warnings?: number
  activeSection?: string
  activeSubsectionLabel?: string
  reportSections?: SidebarReportSection[]
}

const SECTION_ICON_PATHS: Record<string, string> = {
  Overview: 'M4 5h6v6H4zM14 5h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
  'Security Audit': 'M12 3 5 6v6c0 4.5 3 7.8 7 9 4-1.2 7-4.5 7-9V6l-7-3Zm-2.5 9 1.8 1.8 3.5-3.6',
  'PM Lookup': 'M9 5H7a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2M9 5a2 2 0 0 1 2-2h2a2 2 0 0 1 2 2v0a2 2 0 0 1-2 2h-2a2 2 0 0 1-2-2Zm0 9 2 2 4-4',
  'Convert / Migrate': 'M7 7h11l-3-3m3 3-3 3M17 17H6l3 3m-3-3 3-3',
  'Sanitize & Export': 'M12 3 5 6v6c0 4.5 3 7.8 7 9 4-1.2 7-4.5 7-9V6l-7-3Zm-3 9h6',
  'Policies & NAT': 'M4 6h16M4 12h16M4 18h10M17 16l3 2-3 2',
  Objects: 'M12 3 4 7.5 12 12l8-4.5L12 3ZM4 12l8 4.5 8-4.5M4 16.5 12 21l8-4.5',
  'Interfaces & Network': 'M4 6h5v4H4zM15 6h5v4h-5zM9.5 14h5v4h-5zM6.5 10v2h11v-2M12 12v2',
  'Security Profiles': 'M7 11V7a5 5 0 0 1 10 0v4M5 11h14v9H5z',
  VPN: 'M15 7a4 4 0 1 1-3.4 6.1L7 17.7V20H4.5v-2.5L9.9 12A4 4 0 0 1 15 7Z',
  'Users & Auth': 'M16 19v-1a4 4 0 0 0-4-4H7a4 4 0 0 0-4 4v1M9.5 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7ZM21 19v-1a3.5 3.5 0 0 0-2.5-3.3M16.5 3.3a3.5 3.5 0 0 1 0 6.4',
  'WiFi & Switch': 'M5 12.5a10 10 0 0 1 14 0M8.5 15.5a5.5 5.5 0 0 1 7 0M12 19h.01',
  'System & Logs': 'M4 6h16v12H4zM8 10h8M8 14h5',
  'TSF Explorer': 'M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z',
  'Diagnostics & Coverage': 'M9 4h6M9 4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h6a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2M9 10h6M9 14h4',
  'Other Configurations': 'M12 4v16M4 12h16',
  'Read Config': 'M6 4h9l4 4v12H6zM14 4v4h4M9 12h6M9 16h4',
  'Live Collect': 'M4 6h16v10H4zM8 20h8M12 16v4M8 11l2 2-2 2M12.5 14H16',
  'Convert Config': 'M7 7h11l-3-3m3 3-3 3M17 17H6l3 3m-3-3 3-3',
  'Sanitize Config': 'M12 3 5 6v6c0 4.5 3 7.8 7 9 4-1.2 7-4.5 7-9V6l-7-3Zm-3 9h6',
  'Portable CLI': 'M8 9l3 3-3 3m5 0h3M5 4h14a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2Z',
}

function SectionIcon({ label }: { label: string }) {
  const path = SECTION_ICON_PATHS[label] ?? 'M6 4h9l4 4v12H6z'
  return (
    <svg
      className="fw-nav-svg"
      viewBox="0 0 24 24"
      width="15"
      height="15"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={path} />
    </svg>
  )
}

function renderSidebarBody({
  collapsed,
  onToggleCollapse,
  isDrawer = false,
  workspaceMeta,
  onSelectReportSection,
  onNewWorkspace,
  sidebarContent,
  activeMode = 'report',
  onSelectMode,
  liveDeviceAccess = false,
  theme,
  onToggleTheme,
}: {
  collapsed: boolean
  onToggleCollapse?: () => void
  isDrawer?: boolean
  workspaceMeta?: SidebarWorkspaceMeta | null
  onSelectReportSection?: (section: string) => void
  onNewWorkspace?: () => void
  sidebarContent?: ReactNode
  activeMode?: WorkspaceMode
  onSelectMode?: (mode: WorkspaceMode) => void
  liveDeviceAccess?: boolean
  theme?: 'light' | 'dark'
  onToggleTheme?: () => void
}) {
  const visibleSections = (workspaceMeta?.reportSections ?? []).filter(
    (sec) => sec.label !== 'Portable CLI' && (sec.count !== 0 || KEEP_ZERO_COUNT_SECTIONS.has(sec.label)),
  )
  const hasSections = visibleSections.length > 0

  function renderSectionLink(sec: SidebarReportSection, showCount: boolean) {
    const isActive = workspaceMeta?.activeSection === sec.label
    return (
      <a
        key={sec.label}
        href={`#report-tab-${encodeURIComponent(sec.label)}`}
        role="tab"
        aria-selected={isActive}
        aria-label={sec.label}
        className={`fw-nav-btn${isActive ? ' active' : ''}`}
        aria-current={isActive ? 'location' : undefined}
        onClick={(event) => {
          event.preventDefault()
          onSelectReportSection?.(sec.label)
        }}
      >
        <span className="fw-nav-icon" aria-hidden="true">
          <SectionIcon label={sec.label} />
        </span>
        <span className="fw-nav-text">{sec.label}</span>
        {showCount && sec.count != null && (
          <span className={`fw-nav-count${sec.tone ? ` fw-nav-count-${sec.tone}` : ''}`} aria-hidden="true">
            {sec.count.toLocaleString()}
          </span>
        )}
      </a>
    )
  }

  return (
    <>
      <div className={styles.sidebarHeader}>
        <a className="brand" href={import.meta.env.BASE_URL} aria-label="Firewall Tool home" title="Firewall Tool">
          <span className="brand-mark" aria-hidden="true">
            <BrandMark />
          </span>
          {!collapsed && (
            <span className="brand-wordmark">Firewall Tool</span>
          )}
        </a>
        {onToggleCollapse && (
          <button
            type="button"
            className={styles.collapseToggle}
            aria-expanded={isDrawer ? undefined : !collapsed}
            aria-label={isDrawer ? 'Close navigation menu' : collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={isDrawer ? 'Close navigation menu' : collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            onClick={onToggleCollapse}
          >
            <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <rect x="3" y="4" width="18" height="16" rx="2" />
              <path d="M9 4v16" />
              {collapsed ? <path d="m14 10 2 2-2 2" /> : <path d="m16 10-2 2 2 2" />}
            </svg>
          </button>
        )}
      </div>

      {!collapsed && sidebarContent ? (
        <div className={styles.customSidebarSlot}>{sidebarContent}</div>
      ) : !collapsed && hasSections ? (
        <div className="fw-nav-group fw-nav-group-sections">
          <div className="fw-nav-label">Workspace</div>
          <nav className="fw-nav-list" role="tablist" aria-orientation="vertical" aria-label="Report sections navigation">
            {visibleSections.map((sec) => {
              const showCount = sec.group !== 'debug' && sec.group !== 'migration' && sec.label !== 'Diagnostics & Coverage'
              return renderSectionLink(sec, showCount)
            })}
          </nav>
        </div>
      ) : !collapsed && onSelectMode && (
        <div className="fw-nav-group fw-nav-group-sections">
          <div className="fw-nav-label">Workspace Mode</div>
          <nav className="fw-nav-list fw-nav-list-modes" role="tablist" aria-orientation="vertical" aria-label="Workspace mode navigation">
            {WORKSPACE_MODES.map((item) => {
              const isActive = activeMode === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  role="tab"
                  aria-selected={isActive}
                  aria-label={item.label}
                  className={`fw-nav-btn${isActive ? ' active' : ''}`}
                  onClick={() => onSelectMode(item.id)}
                >
                  <span className="fw-nav-icon" aria-hidden="true">
                    <SectionIcon label={item.label} />
                  </span>
                  <span className="fw-nav-text">{item.label}</span>
                  {item.id === 'collect' && !liveDeviceAccess && (
                    <span className="fw-nav-count" aria-label="Local mode only">Local</span>
                  )}
                  {item.id === 'portable_cli' && (
                    <span className="fw-nav-count" aria-label="FortiGate only">FortiGate</span>
                  )}
                </button>
              )
            })}
          </nav>
        </div>
      )}

      <div className="fw-sidebar-bottom">
        {workspaceMeta && onNewWorkspace && (
          <button
            type="button"
            className="fw-sidebar-reset-btn"
            title={collapsed ? 'Load new config' : undefined}
            aria-label="Load new config"
            aria-haspopup="dialog"
            onClick={onNewWorkspace}
          >
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M12 16V4m0 0-4 4m4-4 4 4M4 17v2a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-2" />
            </svg>
            {!collapsed && <span>Load new config</span>}
          </button>
        )}
        {!collapsed && theme && onToggleTheme && (
          <div className={styles.sidebarThemeRow}>
            <ThemeColorPicker theme={theme} />
            <Button
              variant="secondary"
              className={`theme-toggle ${styles.sidebarThemeToggle}`}
              type="button"
              onClick={onToggleTheme}
              aria-pressed={theme === 'dark'}
            >
              {theme === 'dark' ? (
                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <circle cx="12" cy="12" r="4" />
                  <path d="M12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4m11.4-1.4 1.4-1.4" />
                </svg>
              ) : (
                <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M20 15a8 8 0 1 1-11-11 7 7 0 0 0 11 11Z" />
                </svg>
              )}
              <span>{theme === 'dark' ? 'Light' : 'Dark'}</span>
            </Button>
          </div>
        )}
        <ZoomControl collapsed={collapsed} bindShortcuts={!isDrawer} className={styles.sidebarZoom} />
        {import.meta.env.VITE_BROWSER_RUNTIME === '1' ? (
          !collapsed && <div className="fw-sidebar-footer">
            <div className="fw-sidebar-version"><span>Web · {String(import.meta.env.VITE_BROWSER_BUILD || 'local').slice(0, 8)}</span></div>
          </div>
        ) : (
          !isDrawer && <DesktopUpdateFooter collapsed={collapsed} />
        )}
      </div>
    </>
  )
}

export function Sidebar({
  collapsed = false,
  onToggleCollapse,
  mobileOpen = false,
  onClose,
  workspaceMeta,
  onSelectReportSection,
  onNewWorkspace,
  sidebarContent,
  sidebarWidthPx,
  activeMode,
  onSelectMode,
  liveDeviceAccess,
  theme,
  onToggleTheme,
}: {
  collapsed?: boolean
  onToggleCollapse?: () => void
  mobileOpen?: boolean
  onClose?: () => void
  workspaceMeta?: SidebarWorkspaceMeta | null
  onSelectReportSection?: (section: string) => void
  onNewWorkspace?: () => void
  sidebarContent?: ReactNode
  sidebarWidthPx?: number | null
  activeMode?: WorkspaceMode
  onSelectMode?: (mode: WorkspaceMode) => void
  liveDeviceAccess?: boolean
  theme?: 'light' | 'dark'
  onToggleTheme?: () => void
}) {
  const sidebarStyle = !collapsed && sidebarWidthPx ? { width: `min(${sidebarWidthPx}px, 38vw)` } : undefined

  return (
    <>
      <aside className={collapsed ? 'sidebar collapsed' : 'sidebar'} style={sidebarStyle} aria-label="Main navigation">
        {renderSidebarBody({
          collapsed,
          onToggleCollapse,
          workspaceMeta,
          onSelectReportSection,
          onNewWorkspace,
          sidebarContent,
          activeMode,
          onSelectMode,
          liveDeviceAccess,
          theme,
          onToggleTheme,
        })}
      </aside>
      {mobileOpen && (
        <div className="sidebar-mobile-backdrop" role="presentation">
          <div className="sidebar-mobile-scrim" onClick={onClose} />
          <aside className="sidebar-mobile-drawer" aria-label="Mobile navigation">
            {renderSidebarBody({
              collapsed: false,
              isDrawer: true,
              onToggleCollapse: onClose,
              workspaceMeta,
              sidebarContent,
              activeMode,
              liveDeviceAccess,
              theme,
              onToggleTheme,
              onSelectMode: onSelectMode
                ? (mode) => {
                    onSelectMode(mode)
                    onClose?.()
                  }
                : undefined,
              onSelectReportSection: (sec) => {
                onSelectReportSection?.(sec)
                onClose?.()
              },
              onNewWorkspace,
            })}
          </aside>
        </div>
      )}
    </>
  )
}
