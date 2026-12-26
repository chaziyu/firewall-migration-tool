import type { Workspace } from './workspaceTypes'

export const EMPTY_WORKSPACE: Workspace = {
  conversionId: undefined,
  conversionResult: null,
  updatedAt: 0,
  preview: null,
  targetSource: null,
  targetDevice: '',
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

function sameSourceEvidence(nextPreview: Workspace['preview'], prevPreview: Workspace['preview']): boolean {
  if (typeof nextPreview?.source_digest === 'string' && nextPreview.source_digest
    && typeof prevPreview?.source_digest === 'string' && prevPreview.source_digest) {
    return nextPreview.source_digest === prevPreview.source_digest
  }
  const next = nextPreview?.source_evidence
  const prev = prevPreview?.source_evidence
  return next === prev || Boolean(next && prev && next.source_name === prev.source_name
    && next.source_text.length === prev.source_text.length
    && next.source_text.slice(0, 128) === prev.source_text.slice(0, 128)
    && next.source_text.slice(-128) === prev.source_text.slice(-128))
}

function sameTargetSource(next: Workspace['targetSource'], prev: Workspace['targetSource']): boolean {
  return next === prev || Boolean(next && prev && next.source_name === prev.source_name
    && next.source_text.length === prev.source_text.length
    && next.source_text.slice(0, 128) === prev.source_text.slice(0, 128)
    && next.source_text.slice(-128) === prev.source_text.slice(-128))
}

export function saveWorkspace(update: Partial<Workspace>): Promise<void> {
  // Keep sanitized workspace state in memory only.
  const contextChanged = (update.preview !== undefined && !sameSourceEvidence(update.preview, current.preview))
    || (update.targetSource !== undefined && !sameTargetSource(update.targetSource, current.targetSource))
    || (update.targetDevice !== undefined && update.targetDevice !== current.targetDevice)
  current = {
    ...current,
    ...update,
    conversionId: contextChanged ? undefined : (update.conversionId ?? current.conversionId),
    conversionResult: contextChanged ? null : (update.conversionResult ?? current.conversionResult),
    updatedAt: Date.now(),
  }
  return Promise.resolve()
}
