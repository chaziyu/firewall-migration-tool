import type { Workspace } from './workspaceTypes'

const TTL = 24 * 60 * 60 * 1000
const empty = (): Workspace => ({ updatedAt: Date.now(), migrationPairId: '', panosMigration: null, preview: null, targetSource: null, targetDevice: '', decisionDocument: null, deterministicDraft: null, referenceRole: 'TEMPLATE', artifact: null })
let current = empty()

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('fwmigrate-workspace', 1)
    request.onupgradeneeded = () => request.result.createObjectStore('workspace')
    request.onsuccess = () => resolve(request.result)
    request.onerror = () => reject(request.error)
  })
}

async function transact(write: boolean, value?: Workspace | null): Promise<Workspace | undefined> {
  const db = await open()
  try {
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction('workspace', write ? 'readwrite' : 'readonly')
      const store = transaction.objectStore('workspace')
      const request = !write ? store.get('current') : value ? store.put(value, 'current') : store.clear()
      transaction.oncomplete = () => resolve(write ? undefined : request.result as Workspace | undefined)
      transaction.onerror = () => reject(transaction.error)
      transaction.onabort = () => reject(transaction.error)
    })
  } finally { db.close() }
}

export function workspace(): Workspace { return current }

export function workspaceExpired(): boolean { return Boolean(current.preview) && Date.now() - current.updatedAt >= TTL }

export async function restoreWorkspace(): Promise<Workspace> {
  if (workspaceExpired()) current = empty()
  // Customer configuration and migration state are memory-only. Clear data
  // persisted by older releases instead of restoring it into the application.
  if (typeof indexedDB !== 'undefined') await transact(true, null)
  return current
}

function sameSourceEvidence(nextPreview: Workspace['preview'], prevPreview: Workspace['preview']): boolean {
  if (nextPreview?.source_evidence === prevPreview?.source_evidence) return true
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

function sameDecisionDocument(next: Workspace['decisionDocument'], prev: Workspace['decisionDocument']): boolean {
  return next === prev || Boolean(next && prev && next.source_digest === prev.source_digest
    && next.format_version === prev.format_version && next.decisions === prev.decisions)
}

function sameTargetSource(next: Workspace['targetSource'], prev: Workspace['targetSource']): boolean {
  return next === prev || Boolean(next && prev && next.source_name === prev.source_name
    && next.source_text.length === prev.source_text.length
    && next.source_text.slice(0, 128) === prev.source_text.slice(0, 128)
    && next.source_text.slice(-128) === prev.source_text.slice(-128))
}

export function saveWorkspace(update: Partial<Workspace>): Promise<void> {
  // Workflow state can contain sanitized customer configuration and target topology.
  // Keep it in memory only; connection forms and credentials never enter this object.
  const modeChanged = update.workflowMode !== undefined && update.workflowMode !== (current.workflowMode ?? 'offline')
  const pairChanged = update.migrationPairId !== undefined && update.migrationPairId !== current.migrationPairId
  const contextChanged = (update.preview !== undefined && !sameSourceEvidence(update.preview, current.preview))
    || (update.targetSource !== undefined && !sameTargetSource(update.targetSource, current.targetSource))
    || (update.targetDevice !== undefined && update.targetDevice !== current.targetDevice)
    || (update.referenceRole !== undefined && update.referenceRole !== current.referenceRole)
    || modeChanged || pairChanged
  const decisionsChanged = update.decisionDocument !== undefined && !sameDecisionDocument(update.decisionDocument, current.decisionDocument)
  const derivedStateChanged = contextChanged || decisionsChanged
  current = {
    panosMigration: contextChanged ? null : update.panosMigration === undefined ? current.panosMigration : update.panosMigration,
    proposals: update.proposals ?? (contextChanged ? {} : current.proposals ?? {}),
    serviceNames: update.serviceNames ?? (contextChanged ? {} : current.serviceNames ?? {}),
    workflowMode: update.workflowMode ?? current.workflowMode ?? 'offline',
    migrationPairId: update.migrationPairId ?? (contextChanged ? '' : current.migrationPairId ?? ''),
    updatedAt: Date.now(),
    preview: update.preview === undefined ? current.preview : update.preview,
    targetSource: update.targetSource === undefined ? current.targetSource : update.targetSource,
    targetDevice: update.targetDevice ?? current.targetDevice,
    referenceRole: update.referenceRole ?? current.referenceRole,
    decisionDocument: update.decisionDocument === undefined ? (contextChanged ? null : current.decisionDocument) : update.decisionDocument,
    deterministicDraft: update.deterministicDraft === undefined
      ? (derivedStateChanged ? null : current.deterministicDraft)
      : update.deterministicDraft,
    artifact: update.artifact === undefined
      ? (derivedStateChanged ? null : current.artifact)
      : update.artifact,
  }
  return Promise.resolve()
}

export async function clearWorkspace(): Promise<void> {
  current = empty()
  if (typeof globalThis.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
    globalThis.dispatchEvent(new CustomEvent('fwmigrate:session-reset'))
  }
  if (typeof indexedDB !== 'undefined') await transact(true, null)
}
