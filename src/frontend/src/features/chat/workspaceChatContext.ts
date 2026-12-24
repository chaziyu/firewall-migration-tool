import { createContext, useContext, useEffect } from 'react'
import type { WorkspaceMode } from '../../components/layout/workspaceModes'

export type ChatMode = WorkspaceMode | 'general'
export type SafeChatFields = Record<string, string | number | boolean | null>
export type ToolChatSnapshot = { mode: WorkspaceMode; revision: string; fields: SafeChatFields }
export const ToolChatContext = createContext<((snapshot: ToolChatSnapshot | null) => void) | null>(null)

let revisionCounter = 0

// Only callers' explicit primitive allowlists are published, never whole results.
export function useToolChatSnapshot(mode: WorkspaceMode, fields: SafeChatFields, resultIdentity?: unknown) {
  const publish = useContext(ToolChatContext)
  const serialized = JSON.stringify(fields)
  useEffect(() => {
    if (!publish) return
    const revision = Date.now().toString(36) + '-' + (++revisionCounter).toString(36)
    publish({ mode, revision, fields: JSON.parse(serialized) as SafeChatFields })
    return () => publish(null)
  }, [publish, mode, serialized, resultIdentity])
}

