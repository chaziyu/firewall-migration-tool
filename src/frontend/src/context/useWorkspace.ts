import { createContext, useContext, type ReactNode } from 'react'
import type { WorkspaceTopbarActions } from '../components/layout/PageHeader'
import type { SidebarWorkspaceMeta, WorkspaceMode } from '../components/layout/Sidebar'

export type SidebarSlot = {
  content: ReactNode
  widthPx?: number | null
}

export type WorkspaceContextValue = {
  theme: 'light' | 'dark'
  toggleTheme: () => void
  activeMode: WorkspaceMode
  setActiveMode: (mode: WorkspaceMode) => void
  backendStartupState: 'starting' | 'ready' | 'failed'
  retryCapabilities: () => void
  liveDeviceAccess: boolean
  offlineBackupEnabled?: boolean
  tsfEnabled?: boolean
  checkpointBackupMaxBytes?: number
  fmcBackupMaxBytes?: number
  tsfMaxZipMb: number
  maxUploadMb: number
  workspaceMeta: SidebarWorkspaceMeta | null
  setWorkspaceMeta: (meta: SidebarWorkspaceMeta | null) => void
  workspaceActions: WorkspaceTopbarActions | null
  setWorkspaceActions: (actions: WorkspaceTopbarActions | null) => void
  sidebarSlot: SidebarSlot | null
  setSidebarSlot: (slot: SidebarSlot | null) => void
  selectedReportSection: { section: string; seq: number } | null
  selectReportSection: (section: string) => void
  newWorkspace: () => Promise<void>
  resetting: boolean
  workspaceError: string | null
  workspaceKey: number
}

export const WorkspaceContext = createContext<WorkspaceContextValue | null>(null)

export function useWorkspace(): WorkspaceContextValue {
  const ctx = useContext(WorkspaceContext)
  if (!ctx) {
    throw new Error('useWorkspace must be used within WorkspaceProvider')
  }
  return ctx
}

export function useWorkspaceOptional(): WorkspaceContextValue | null {
  return useContext(WorkspaceContext)
}
