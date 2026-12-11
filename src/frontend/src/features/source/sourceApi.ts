import { apiFetch, postBlob, postForm, postJson, RequestError } from '../../api/client'
import { getDesktopApi } from '../../utils/desktop'
import { isDesktopIpcTransportActive, runDesktopIpcTask } from '../../api/transports/ipc.ts'
import type { SourceEvidence } from '../../storage/workspaceTypes'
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
  SourcePreviewData,
  SourceVendor,
  SourceVendorOption,
  SslToIpsecResponse,
  WhereUsedResponse,
} from './types'
export { loadMigrationPairs } from '../migration/pairApi'

const sourceDigestRegistry = new WeakMap<object, string>()
const sourceEvidenceIds = new WeakMap<object, number>()
let nextSourceEvidenceId = 1

export function getEvidenceIdentity(evidence: SourceEvidence | null | undefined, digest?: string | null): string {
  if (digest) return digest
  if (!evidence || typeof evidence !== 'object') return ''
  let id = sourceEvidenceIds.get(evidence)
  if (id === undefined) {
    id = nextSourceEvidenceId++
    sourceEvidenceIds.set(evidence, id)
  }
  return `source-${id}`
}

export function rememberSourceDigest(source: SourceEvidence | null | undefined, digest: string | null | undefined): void {
  if (source && typeof source === 'object' && typeof digest === 'string' && /^[0-9a-f]{64}$/.test(digest)) {
    sourceDigestRegistry.set(source, digest)
    source.source_digest = digest
  }
}

function getSourceDigest(source: SourceEvidence | null | undefined): string | undefined {
  if (!source || typeof source !== 'object') return undefined
  return sourceDigestRegistry.get(source) ?? (typeof source.source_digest === 'string' ? source.source_digest : undefined)
}

function isSourceExpiredError(error: unknown): boolean {
  return error instanceof RequestError && (error.status === 410 || error.details.error_code === 'source_expired')
}

async function postSourceJson<T>(
  path: string,
  vendor: SourceVendor,
  source: SourceEvidence,
  extra: Record<string, unknown> = {},
  options: { signal?: AbortSignal } = {},
): Promise<T> {
  const digest = getSourceDigest(source)
  if (!digest || vendor === 'cisco_asa') {
    return postJson<T>(path, { source_vendor: vendor, source, ...extra }, options.signal)
  }
  try {
    return await postJson<T>(path, {
      source_vendor: vendor,
      source_digest: digest,
      ...(source.source_name ? { source_name: source.source_name } : {}),
      ...extra,
    }, options.signal)
  } catch (error) {
    if (!isSourceExpiredError(error) || isDesktopIpcTransportActive()) throw error
    sourceDigestRegistry.delete(source)
    return postJson<T>(path, { source_vendor: vendor, source, ...extra }, options.signal)
  }
}

async function postSourceBlob(
  path: string,
  vendor: SourceVendor,
  source: SourceEvidence,
  extra: Record<string, unknown>,
  options: Parameters<typeof postBlob>[2],
): Promise<Blob> {
  const digest = getSourceDigest(source)
  if (!digest || vendor === 'cisco_asa') {
    return postBlob(path, { source_vendor: vendor, source, ...extra }, options)
  }
  try {
    return await postBlob(path, {
      source_vendor: vendor,
      source_digest: digest,
      ...(source.source_name ? { source_name: source.source_name } : {}),
      ...extra,
    }, options)
  } catch (error) {
    if (!isSourceExpiredError(error) || isDesktopIpcTransportActive()) throw error
    sourceDigestRegistry.delete(source)
    return postBlob(path, { source_vendor: vendor, source, ...extra }, options)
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

export function previewSource(file: File, vendor: SourceVendor) {
  const formData = new FormData()
  formData.append('file', file)
  formData.append('source_vendor', vendor)
  formData.append('defer_details', 'true')
  return postForm<SourcePreviewData>('/api/preview', formData).then((result) => {
    rememberSourceDigest(result.source_evidence, result.source_digest)
    return result
  })
}

export function fetchPreviewSection(vendor: SourceVendor, source: SourceEvidence, section: string, options?: { signal?: AbortSignal }) {
  const load = () => postSourceJson<{ rows: Record<string, unknown>[] }>('/api/preview/section', vendor, source, { section }, options)
  if (!isDesktopIpcTransportActive()) return load()
  return load().catch(async (error: unknown) => {
    const digest = getSourceDigest(source)
    if (!isSourceExpiredError(error) || !digest || !source.source_text) throw error
    const restored = await runDesktopIpcTask<{ source_digest: string }>('source.restore', {
      vendor,
      source: {
        vendor,
        source_text: source.source_text,
        ...(source.source_name ? { source_name: source.source_name } : {}),
        source_digest: digest,
      },
    }, options?.signal)
    if (restored.source_digest !== digest) throw new Error('Restored source did not match this preview.')
    return load()
  })
}

export function downloadSourceWorkbook(vendor: SourceVendor, source: SourceEvidence, profile: 'fast' | 'full', signal?: AbortSignal) {
  return postSourceBlob('/api/extract/excel', vendor, source, {
    excel_profile: profile,
  }, { signal, contentTypes: ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/octet-stream'], requireNonEmpty: true })
}

export async function saveSourceWorkbookOverDesktopIpc(
  vendor: SourceVendor,
  source: SourceEvidence,
  profile: 'fast' | 'full',
  filename: string,
  signal?: AbortSignal,
): Promise<{ status: 'saved' | 'cancelled'; filename: string; path?: string } | null> {
  if (!isDesktopIpcTransportActive()) return null
  const digest = getSourceDigest(source)
  if (!digest) throw new Error('Source analysis expired; reopen the configuration.')
  const artifact = await runDesktopIpcTask<{ artifact_token: string; filename?: string }>(
    'source.export_excel', { vendor, source_digest: digest, profile }, signal,
  )
  signal?.throwIfAborted()
  const save = getDesktopApi()?.save_artifact
  if (!save) throw new Error('Native artifact saving is not available')
  const result = await save(artifact.artifact_token, filename)
  if (result.cancelled) return { status: 'cancelled', filename }
  if (!result.saved) throw new Error(result.error || 'Could not save the workbook')
  return { status: 'saved', filename: result.filename || filename, ...(result.path ? { path: result.path } : {}) }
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
    rememberSourceDigest(result.snapshot, result.preview?.source_digest)
    rememberSourceDigest(result.preview?.source_evidence, result.preview?.source_digest)
    return result
  })
}

export async function fetchLifecycleStatus(
  params: LifecycleRefreshParams,
  signal?: AbortSignal,
): Promise<LifecycleCardData> {
  const query = new URLSearchParams()
  query.set('vendor', params.vendor)
  if (params.vendor === 'fortigate') {
    if (params.model) query.set('model', params.model)
    if (params.firmware) query.set('firmware', params.firmware)
  } else {
    if (params.version) query.set('version', params.version)
    if (typeof params.exact === 'boolean') query.set('exact', params.exact ? 'true' : 'false')
  }
  const response = await apiFetch(`/api/lifecycle?${query.toString()}`, { signal })
  const data = (await response.json()) as { success?: boolean; error?: string; lifecycle?: LifecycleCardData }
  if (!response.ok || data.success === false || !data.lifecycle) {
    throw new Error(data.error || 'Could not refresh lifecycle status')
  }
  return data.lifecycle
}

export function searchWhereUsed(
  vendor: SourceVendor,
  source: SourceEvidence,
  query: string,
): Promise<WhereUsedResponse> {
  return postSourceJson<WhereUsedResponse>('/api/source/where-used', vendor, source, { query })
}

export function fetchSecurityAudit(
  vendor: SourceVendor,
  source: SourceEvidence,
  options?: { signal?: AbortSignal },
): Promise<SecurityAuditResponse> {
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
): Promise<Blob> {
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
      sourceDigestRegistry.delete(source)
    }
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
): Promise<SslToIpsecResponse> {
  return postSourceJson<SslToIpsecResponse>('/api/source/ssl-to-ipsec', vendor, source, vdom ? { vdom } : {})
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
