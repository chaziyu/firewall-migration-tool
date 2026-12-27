import type { Workspace } from './workspaceTypes'

export const EMPTY_WORKSPACE: Workspace = {
  updatedAt: 0,
  preview: null,
}

let current: Workspace = { ...EMPTY_WORKSPACE }

export function workspace(): Workspace {
  return current
}

export function workspaceExpired(): boolean {
  return false
}

export function restoreWorkspace(): Promise<Workspace> {
  return Promise.resolve(current)
}

export function loadWorkspace(): Promise<Workspace> {
  return Promise.resolve(current)
}

export function clearWorkspace(): Promise<void> {
  current = { ...EMPTY_WORKSPACE, updatedAt: Date.now() }
  return Promise.resolve()
}

export function saveWorkspace(update: Partial<Workspace>): Promise<void> {
  // Keep workspace state in memory only.
  current = { ...current, ...update, updatedAt: Date.now() }
  return Promise.resolve()
}
