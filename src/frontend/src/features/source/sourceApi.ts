import type { Mode, Query, Response as AnalysisResponse } from '../report/objects/analysis/types'
import type { ExportDownload } from '../../platform/desktop/transfers'
import {
  apiFetch,
  assertCurrentSession,
  deleteSourceDigest,
  getSessionEpoch,
  getSourceDigest,
  isSourceExpiredError,
  postBlob,
  postForm,
  postJson,
  postJsonDeduplicated,
  rememberSourceDigest,
  RequestError,
} from '../../api/client'
export {
  getSessionEpoch,
  getSourceDigest,
  rememberSourceDigest,
  resetSourceSessionState,
} from '../../api/client'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { uploadCheckpointBackup } from './checkpointBackupApi'
import type {
  ConfigDiffResponse,
  ExposureProbeResponse,
  LifecycleCardData,
  LifecycleRefreshParams,
  PacketTraceRequest,
  PacketTraceResponse,
  PmChecklistResponse,
  PolicyLookupRequest,
  PolicyLookupResponse,
  PortableCliRequestOptions,
  PortableCliResponse,
  RouteLookupRequest,
  RouteLookupResponse,
  SanitizeRequestOptions,
  SanitizeResponse,
  SecurityAuditResponse,
  OverviewAssessment,
  SourcePreviewData,
  SourceVendor,
  SourceVendorOption,
  SslToIpsecResponse,
  WhereUsedResponse,
} from './types'
export { listConversionPairs } from '../conversion/conversionApi'

const sourceEvidenceIds = new WeakMap<object, number>()
const sourceEvidenceKeys = new WeakMap<object, string>()
const sourceFiles = new WeakMap<object, { file: File; vendor: SourceVendor }>()
const sourceRestoreRequests = new WeakMap<object, Promise<void>>()
let nextSourceEvidenceId = 1

export function getEvidenceIdentity(evidence: SourceEvidence | null | undefined, digest?: string | null, evidenceId?: string | null): string {
  if (digest && evidenceId) return `${digest}:${evidenceId}`
  if (digest && evidenceId !== null) return digest
  if (!evidence || typeof evidence !== 'object') return digest ?? ''
  let id = sourceEvidenceIds.get(evidence)
  if (id === undefined) {
    id = nextSourceEvidenceId++
    sourceEvidenceIds.set(evidence, id)
  }
  return digest ? `${digest}:source-${id}` : `source-${id}`
}

export function rememberReturnedDigest(source: SourceEvidence | null | undefined, result: unknown): void {
  if (result && typeof result === 'object' && 'source_digest' in result && typeof result.source_digest === 'string') {
    rememberSourceDigest(source, result.source_digest)
    if (source && 'evidence_id' in result && typeof result.evidence_id === 'string') {
      sourceEvidenceKeys.set(source, result.evidence_id)
    }
  }
}

async function restoreUploadedSource(
  source: SourceEvidence,
  vendor: SourceVendor,
  expectedEpoch: number,
): Promise<void> {
  let pending = sourceRestoreRequests.get(source)
  if (!pending) {
    const retained = sourceFiles.get(source)
    if (!retained || retained.vendor !== vendor) {
      throw new Error('The source session expired. Select the original configuration file again to continue.')
    }
    pending = previewSource(retained.file, vendor).then((restored) => {
      assertCurrentSession(expectedEpoch)
      if (!restored.source_digest) {
        throw new Error('The source could not be restored. Select the original configuration file again.')
      }
      rememberSourceDigest(source, restored.source_digest)
      if (restored.evidence_id) sourceEvidenceKeys.set(source, restored.evidence_id)
    })
    sourceRestoreRequests.set(source, pending)
  }
  try {
    await pending
    assertCurrentSession(expectedEpoch)
  } finally {
    if (sourceRestoreRequests.get(source) === pending) sourceRestoreRequests.delete(source)
  }
}

function sourcePayload(vendor: SourceVendor, source: SourceEvidence): Record<string, unknown> {
  if (typeof source.source_text !== 'string') {
    throw new Error('The source session expired. Select the original configuration file again to continue.')
  }
  return { source_vendor: vendor, source, }
}

async function postSourceJson<T>(
  path: string,
  vendor: SourceVendor,
  source: SourceEvidence,
  extra: Record<string, unknown> = {},
  options: { signal?: AbortSignal; evidenceId?: string | null } = {},
): Promise<T> {
  const expectedEpoch = getSessionEpoch()
  let digest = getSourceDigest(source)
  if (!digest && typeof source.source_text !== 'string') {
    await restoreUploadedSource(source, vendor, expectedEpoch)
    digest = getSourceDigest(source)
  }
  if (!digest) {
    const result = await postJson<T>(path, { ...sourcePayload(vendor, source), ...extra }, options.signal)
    assertCurrentSession(expectedEpoch)
    rememberReturnedDigest(source, result)
    return result
  }
  const evidenceId = options.evidenceId ?? sourceEvidenceKeys.get(source)
  const dedupeKey = JSON.stringify([expectedEpoch, vendor, digest, evidenceId ?? null, source.source_name ?? null, extra])
  try {
    const result = await postJsonDeduplicated<T>(path, {
      source_vendor: vendor,
      source_digest: digest,
      ...(evidenceId ? { evidence_id: evidenceId } : {}),
      ...(source.source_name ? { source_name: source.source_name } : {}),
      ...extra,
    }, dedupeKey, options.signal)
    assertCurrentSession(expectedEpoch)
    return result
  } catch (error) {
    assertCurrentSession(expectedEpoch)
    if (!isSourceExpiredError(error)) throw error
    const newerDigest = getSourceDigest(source)
    if (newerDigest && newerDigest !== digest) {
      const newerEvidenceId = sourceEvidenceKeys.get(source)
      const retried = await postJsonDeduplicated<T>(path, {
        source_vendor: vendor,
        source_digest: newerDigest,
        ...(newerEvidenceId ? { evidence_id: newerEvidenceId } : {}),
        ...(source.source_name ? { source_name: source.source_name } : {}),
        ...extra,
      }, `${dedupeKey}:newer`, options.signal)
      assertCurrentSession(expectedEpoch)
      return retried
    }
    deleteSourceDigest(source)
    if (typeof source.source_text !== 'string') {
      await restoreUploadedSource(source, vendor, expectedEpoch)
      const restoredDigest = getSourceDigest(source)
      if (!restoredDigest) throw new Error('The source could not be restored. Select the original configuration file again.', { cause: error })
      const restoredEvidenceId = sourceEvidenceKeys.get(source)
      const rehydrated = await postJsonDeduplicated<T>(path, {
        source_vendor: vendor,
        source_digest: restoredDigest,
        ...(restoredEvidenceId ? { evidence_id: restoredEvidenceId } : {}),
        ...(source.source_name ? { source_name: source.source_name } : {}),
        ...extra,
      }, `${dedupeKey}:rehydrate`, options.signal)
      assertCurrentSession(expectedEpoch)
      return rehydrated
    }
    const rehydrated = await postJsonDeduplicated<T>(path, {
      ...sourcePayload(vendor, source), ...extra,
    }, `${dedupeKey}:rehydrate`, options.signal)
    assertCurrentSession(expectedEpoch)
    rememberReturnedDigest(source, rehydrated)
    return rehydrated
  }
}

async function postSourceBlob(
  path: string,
  vendor: SourceVendor,
  source: SourceEvidence,
  extra: Record<string, unknown>,
  options: Parameters<typeof postBlob>[2],
): Promise<ExportDownload> {
  const expectedEpoch = getSessionEpoch()
  let digest = getSourceDigest(source)
  if (!digest && typeof source.source_text !== 'string') {
    await restoreUploadedSource(source, vendor, expectedEpoch)
    digest = getSourceDigest(source)
  }
  const evidenceId = sourceEvidenceKeys.get(source)
  if (!digest) {
    const blob = await postBlob(path, { ...sourcePayload(vendor, source), ...extra }, options)
    assertCurrentSession(expectedEpoch)
    return blob
  }
  try {
    const blob = await postBlob(path, {
      source_vendor: vendor,
      source_digest: digest,
      ...(evidenceId ? { evidence_id: evidenceId } : {}),
      ...(source.source_name ? { source_name: source.source_name } : {}),
      ...extra,
    }, options)
    assertCurrentSession(expectedEpoch)
    return blob
  } catch (error) {
    assertCurrentSession(expectedEpoch)
    if (!isSourceExpiredError(error)) throw error
    const newerDigest = getSourceDigest(source)
    if (newerDigest && newerDigest !== digest) {
      const blob = await postBlob(path, {
        source_vendor: vendor,
        source_digest: newerDigest,
        ...(sourceEvidenceKeys.get(source) ? { evidence_id: sourceEvidenceKeys.get(source) } : {}),
        ...(source.source_name ? { source_name: source.source_name } : {}),
        ...extra,
      }, options)
      assertCurrentSession(expectedEpoch)
      return blob
    }
    deleteSourceDigest(source)
    if (typeof source.source_text !== 'string') {
      await restoreUploadedSource(source, vendor, expectedEpoch)
      const restoredDigest = getSourceDigest(source)
      if (!restoredDigest) throw new Error('The source could not be restored. Select the original configuration file again.', { cause: error })
      const blob = await postBlob(path, {
        source_vendor: vendor,
        source_digest: restoredDigest,
        ...(sourceEvidenceKeys.get(source) ? { evidence_id: sourceEvidenceKeys.get(source) } : {}),
        ...(source.source_name ? { source_name: source.source_name } : {}),
        ...extra,
      }, options)
      assertCurrentSession(expectedEpoch)
      return blob
    }
    const blob = await postBlob(path, { ...sourcePayload(vendor, source), ...extra }, options)
    assertCurrentSession(expectedEpoch)
    return blob
  }
}

export async function loadSourceVendors(): Promise<SourceVendorOption[]> {
  const response = await apiFetch('/api/vendors')
  const data: unknown = await response.json()
  if (!response.ok || !isVendorResponse(data)) {
    const message = typeof data === 'object' && data !== null && 'error' in data && typeof data.error === 'string'
      ? data.error
      : 'Could not load vendors'
    throw new Error(message)
  }
  return data.sources
}

function isVendorResponse(value: unknown): value is { sources: SourceVendorOption[] } {
  return typeof value === 'object' && value !== null && 'sources' in value && Array.isArray(value.sources)
    && value.sources.every((vendor: unknown) => typeof vendor === 'object' && vendor !== null
      && 'vendor_id' in vendor && typeof vendor.vendor_id === 'string'
      && 'display_name' in vendor && typeof vendor.display_name === 'string'
      && 'file_extensions' in vendor && Array.isArray(vendor.file_extensions)
      && vendor.file_extensions.every((extension: unknown) => typeof extension === 'string'))
}

export async function previewCheckpointBackup(file: File, signal?: AbortSignal): Promise<SourcePreviewData> {
  const expectedEpoch = getSessionEpoch()
  const result = await uploadCheckpointBackup(file, signal)
  assertCurrentSession(expectedEpoch)
  rememberReturnedDigest(result.source_evidence, result)
  return result
}

export async function previewSource(file: File, vendor: SourceVendor) {
  const expectedEpoch = getSessionEpoch()
  const formData = new FormData()
  formData.append('file', file)
  formData.append('source_vendor', vendor)
  formData.append('defer_details', 'true')
  const result = await postForm<SourcePreviewData>('/api/preview', formData)
  assertCurrentSession(expectedEpoch)
  if (result.source_evidence) sourceFiles.set(result.source_evidence, { file, vendor })
  rememberReturnedDigest(result.source_evidence, result)
  return result
}

type ReportSectionResult = { rows: Record<string, unknown>[] }
type ReportSectionPage = ReportSectionResult & { total: number; total_unfiltered: number; offset: number; next_offset: number | null }

export async function fetchPreviewSection(vendor: SourceVendor, source: SourceEvidence, section: string, options?: { signal?: AbortSignal; evidenceId?: string | null }): Promise<ReportSectionResult> {
  const request = <T extends ReportSectionResult>(extra: Record<string, unknown> = {}) => source.format === 'fmc-backup-session-v1'
    ? postJson<T>('/api/fmc-backup/section', { backup_id: source.backup_id, backup_revision_token: source.backup_revision_token, section, ...extra }, options?.signal)
    : postSourceJson<T>('/api/preview/section', vendor, source, { section, ...extra }, options)
  try {
    return await request<ReportSectionResult>()
  } catch (error) {
    // The static worker has a hard response size limit. In that case only,
    // collect bounded chunks transparently; the UI never displays page controls.
    if (!(error instanceof RequestError) || error.code !== 'browser_response_limit') throw error
  }
  const rows: Record<string, unknown>[] = []
  let offset = 0
  let total: number | undefined
  for (;;) {
    options?.signal?.throwIfAborted()
    const page = await request<ReportSectionPage>({ page: { offset, limit: 500, search: '' } })
    total ??= page.total_unfiltered
    if (!Number.isSafeInteger(total) || total < 0 || page.offset !== offset || page.total !== total || page.total_unfiltered !== total) {
      throw new Error('Report inventory changed while loading; retry the section.')
    }
    for (const row of page.rows) rows.push(row)
    if (page.next_offset === null) {
      if (rows.length !== total) throw new Error('Report inventory is incomplete; retry the section.')
      return { rows }
    }
    if (!page.rows.length || page.next_offset !== rows.length || page.next_offset >= total) {
      throw new Error('Invalid report inventory continuation; retry the section.')
    }
    offset = page.next_offset
  }
}

export interface IdentityReference {
  configured_name: string
  reference_field: string
  resolution_status?: string
  section?: string | null
  object_id?: string | null
  scope?: string | null
}

export function fetchIdentityReferences(vendor: SourceVendor, source: SourceEvidence, section: string, objectId: string, signal?: AbortSignal) {
  return postSourceJson<{ dependencies: IdentityReference[]; consumers: IdentityReference[] }>(
    '/api/preview/section', vendor, source, { section, identity_object_id: objectId }, { signal },
  )
}

export function fetchPolicyRelationships(vendor: SourceVendor, source: SourceEvidence, section: string, objectId: string, signal?: AbortSignal) {
  return postSourceJson<{ edges: import('../report/relationships/policyModel').ReferenceEdge[]; coverage: string; source_digest: string }>(
    '/api/preview/section', vendor, source, { section, relationship_object_id: objectId }, { signal },
  )
}

export function fetchObjectAnalysis<M extends Mode>(
  vendor: SourceVendor, source: SourceEvidence, analysisType: M, options: Query & { signal?: AbortSignal } = {},
) {
  const { signal, ...pagination } = options
  return postSourceJson<AnalysisResponse<M>>(
    '/api/source-objects/analysis', vendor, source,
    { analysis_type: analysisType, ...pagination }, { signal },
  )
}

export function downloadSourceWorkbook(vendor: SourceVendor, source: SourceEvidence, profile: 'fast' | 'full', signal?: AbortSignal) {
  if (source.format === 'fmc-backup-session-v1') {
    return postBlob('/api/fmc-backup/excel', { backup_id: source.backup_id, backup_revision_token: source.backup_revision_token, excel_profile: profile }, {
      signal, contentTypes: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/octet-stream'], requireNonEmpty: true,
    })
  }
  return postSourceBlob('/api/extract/excel', vendor, source, {
    excel_profile: profile,
  }, { signal, contentTypes: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/octet-stream'], requireNonEmpty: true })
}

export function importCollectionSnapshot(file: File) {
  const formData = new FormData()
  formData.append('file', file)
  return postForm<{
    snapshot: SourceEvidence
    vendor_id: SourceVendor
    preview: SourcePreviewData
    collection: { status: string; warnings: string[] }
  }>('/api/collection/snapshot/import', formData).then((result) => {
    rememberReturnedDigest(result.snapshot, result.preview)
    rememberReturnedDigest(result.preview?.source_evidence, result.preview)
    return result
  })
}

const lifecycleRequests = new Map<string, Promise<LifecycleCardData>>()

export async function fetchLifecycleStatus(
  params: LifecycleRefreshParams,
  signal?: AbortSignal,
): Promise<LifecycleCardData> {
  const query = new URLSearchParams()
  query.set('vendor', params.vendor)
  if (params.model) query.set('model', params.model)
  if (params.vendor === 'fortigate') {
    if (params.firmware) query.set('firmware', params.firmware)
  } else {
    if (params.version) query.set('version', params.version)
    if (typeof params.exact === 'boolean') query.set('exact', params.exact ? 'true' : 'false')
  }
  const key = query.toString()
  let pending = lifecycleRequests.get(key)
  if (!pending) {
    pending = (async () => {
      const response = await apiFetch(`/api/lifecycle?${key}`)
      const data = (await response.json()) as { success?: boolean; error?: string; lifecycle?: LifecycleCardData }
      if (!response.ok || data.success === false || !data.lifecycle) {
        throw new Error(data.error || 'Could not refresh lifecycle status')
      }
      return data.lifecycle
    })()
    lifecycleRequests.set(key, pending)
    void pending.finally(() => {
      if (lifecycleRequests.get(key) === pending) lifecycleRequests.delete(key)
    }).catch(() => undefined)
  }
  if (!signal) return pending
  if (signal.aborted) throw new DOMException('Request aborted', 'AbortError')
  return new Promise<LifecycleCardData>((resolve, reject) => {
    const abort = () => reject(new DOMException('Request aborted', 'AbortError'))
    signal.addEventListener('abort', abort, { once: true })
    pending.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort))
  })
}

export function searchWhereUsed(
  vendor: SourceVendor,
  source: SourceEvidence,
  query: string,
): Promise<WhereUsedResponse> {
  if (source.format === 'fmc-backup-session-v1') {
    return postJson<WhereUsedResponse>('/api/source/where-used', {
      source_vendor: vendor, source, query,
    })
  }
  return postSourceJson<WhereUsedResponse>('/api/source/where-used', vendor, source, { query })
}

export function fetchOverviewAssessment(
  vendor: SourceVendor,
  source: SourceEvidence,
  options?: { signal?: AbortSignal; evidenceId?: string | null },
): Promise<OverviewAssessment> {
  if (source.format === 'fmc-backup-session-v1') {
    return postJson<OverviewAssessment>('/api/fmc-backup/overview', {
      backup_id: source.backup_id, backup_revision_token: source.backup_revision_token,
    }, options?.signal)
  }
  return postSourceJson<OverviewAssessment>('/api/source/overview', vendor, source, {}, options)
}

export function fetchSecurityAudit(
  vendor: SourceVendor,
  source: SourceEvidence,
  options?: { signal?: AbortSignal },
): Promise<SecurityAuditResponse> {
  if (source.format === 'fmc-backup-session-v1') {
    return postJson<SecurityAuditResponse>('/api/fmc-backup/audit', {
      backup_id: source.backup_id, backup_revision_token: source.backup_revision_token,
    }, options?.signal)
  }
  return postSourceJson<SecurityAuditResponse>('/api/source/audit', vendor, source, {}, options)
}

export function probePublicExposure(
  vendor: SourceVendor,
  source: SourceEvidence,
): Promise<ExposureProbeResponse> {
  return postSourceJson<ExposureProbeResponse>('/api/source/exposure-probe', vendor, source)
}

export function fetchPmLookup(
  vendor: SourceVendor,
  source: SourceEvidence,
): Promise<PmChecklistResponse> {
  return postSourceJson<PmChecklistResponse>('/api/source/pm-lookup', vendor, source)
}

export function downloadPmLookupExcel(
  vendor: SourceVendor,
  source: SourceEvidence,
  signal?: AbortSignal,
): Promise<ExportDownload> {
  return postSourceBlob('/api/source/pm-lookup/export', vendor, source, {}, {
    signal,
    contentTypes: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/octet-stream'],
    requireNonEmpty: true,
  })
}

export function runPolicyLookup(
  vendor: SourceVendor,
  source: SourceEvidence,
  params: PolicyLookupRequest,
): Promise<PolicyLookupResponse> {
  return postSourceJson<PolicyLookupResponse>('/api/source/policy-lookup', vendor, source, { ...params })
}

export function runRouteLookup(
  vendor: SourceVendor,
  source: SourceEvidence,
  params: RouteLookupRequest,
): Promise<RouteLookupResponse> {
  return postSourceJson<RouteLookupResponse>('/api/source/route-lookup', vendor, source, { ...params })
}

export function runPacketTrace(
  vendor: SourceVendor,
  source: SourceEvidence,
  params: PacketTraceRequest,
): Promise<PacketTraceResponse> {
  return postSourceJson<PacketTraceResponse>('/api/source/packet-trace', vendor, source, { ...params })
}

export async function runConfigDiff(
  vendor: SourceVendor,
  source: SourceEvidence,
  compareFile: File,
): Promise<ConfigDiffResponse> {
  const expectedEpoch = getSessionEpoch()
  const digest = getSourceDigest(source)
  if (digest) {
    const formData = new FormData()
    formData.append('source_vendor', vendor)
    formData.append('source_digest', digest)
    if (source.source_name) formData.append('source_name', source.source_name)
    formData.append('compare_file', compareFile)
    try {
      return await postForm<ConfigDiffResponse>('/api/source/config-diff', formData)
    } catch (error) {
      if (!isSourceExpiredError(error)) throw error
      const newerDigest = getSourceDigest(source)
      if (newerDigest && newerDigest !== digest) {
        const restoredForm = new FormData()
        restoredForm.append('source_vendor', vendor)
        restoredForm.append('source_digest', newerDigest)
        const evidenceId = sourceEvidenceKeys.get(source)
        if (evidenceId) restoredForm.append('evidence_id', evidenceId)
        if (source.source_name) restoredForm.append('source_name', source.source_name)
        restoredForm.append('compare_file', compareFile)
        return postForm<ConfigDiffResponse>('/api/source/config-diff', restoredForm)
      }
      deleteSourceDigest(source)
      await restoreUploadedSource(source, vendor, expectedEpoch)
      assertCurrentSession(expectedEpoch)
      const restoredDigest = getSourceDigest(source)
      if (!restoredDigest) throw new Error('The source could not be restored. Select the original configuration file again.', { cause: error })
      const restoredForm = new FormData()
      restoredForm.append('source_vendor', vendor)
      restoredForm.append('source_digest', restoredDigest)
      const evidenceId = sourceEvidenceKeys.get(source)
      if (evidenceId) restoredForm.append('evidence_id', evidenceId)
      if (source.source_name) restoredForm.append('source_name', source.source_name)
      restoredForm.append('compare_file', compareFile)
      const restored = await postForm<ConfigDiffResponse>('/api/source/config-diff', restoredForm)
      assertCurrentSession(expectedEpoch)
      return restored
    }
  }
  if (typeof source.source_text !== 'string') {
    await restoreUploadedSource(source, vendor, expectedEpoch)
    assertCurrentSession(expectedEpoch)
    const restoredDigest = getSourceDigest(source)
    if (!restoredDigest) throw new Error('The source could not be restored. Select the original configuration file again.')
    const formData = new FormData()
    formData.append('source_vendor', vendor)
    formData.append('source_digest', restoredDigest)
    const evidenceId = sourceEvidenceKeys.get(source)
    if (evidenceId) formData.append('evidence_id', evidenceId)
    if (source.source_name) formData.append('source_name', source.source_name)
    formData.append('compare_file', compareFile)
    return postForm<ConfigDiffResponse>('/api/source/config-diff', formData)
  }
  const formData = new FormData()
  formData.append('source_vendor', vendor)
  formData.append('source', JSON.stringify(source))
  formData.append('compare_file', compareFile)
  return postForm<ConfigDiffResponse>('/api/source/config-diff', formData)
}

export function fetchSslToIpsec(
  vendor: SourceVendor,
  source: SourceEvidence,
  vdom?: string,
  overrides?: import('./types').SslToIpsecOverrides,
): Promise<SslToIpsecResponse> {
  return postSourceJson<SslToIpsecResponse>('/api/source/ssl-to-ipsec', vendor, source, { ...(vdom ? { vdom } : {}), ...(overrides ? { overrides } : {}) })
}

export function sanitizeLoadedConfig(
  vendor: SourceVendor,
  source: SourceEvidence,
  options: SanitizeRequestOptions,
): Promise<SanitizeResponse> {
  return postSourceJson<SanitizeResponse>('/api/source/sanitize', vendor, source, { ...options })
}

export function sanitizeUploadedConfig(
  file: File,
  options: SanitizeRequestOptions,
): Promise<SanitizeResponse> {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('mode', options.mode)
  formData.append('shift_private_ips', options.shift_private_ips ? 'true' : 'false')
  formData.append('mask_comments', options.mask_comments ? 'true' : 'false')
  formData.append('custom_keywords', options.custom_keywords)
  return postForm<SanitizeResponse>('/api/source/sanitize', formData)
}

export function generateFortiGatePortableCliLoaded(
  source: SourceEvidence,
  options: PortableCliRequestOptions,
): Promise<PortableCliResponse> {
  return postSourceJson<PortableCliResponse>('/api/fortigate/portable-cli', 'fortigate', source, {
    ...(options.categories ? { categories: options.categories } : {}),
    secret_mode: options.secret_mode,
    ...(options.vdoms ? { vdoms: options.vdoms } : {}),
    strip_vdom_wrapper: options.strip_vdom_wrapper,
    interface_map: options.interface_map,
  })
}

export function generateFortiGatePortableCliUpload(
  file: File,
  options: PortableCliRequestOptions,
): Promise<PortableCliResponse> {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('source_vendor', 'fortigate')
  if (options.categories) {
    formData.append('categories', JSON.stringify(options.categories))
  }
  formData.append('secret_mode', options.secret_mode)
  if (options.vdoms) {
    formData.append('vdoms', JSON.stringify(options.vdoms))
  }
  formData.append('strip_vdom_wrapper', options.strip_vdom_wrapper ? 'true' : 'false')
  formData.append('interface_map', JSON.stringify(options.interface_map))
  return postForm<PortableCliResponse>('/api/fortigate/portable-cli', formData)
}
