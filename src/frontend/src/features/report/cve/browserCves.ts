import type { CveRecord, CveReferenceResponse } from './cveApi'

const MONITOR_URL = 'https://security-cve-monitor.23120943.workers.dev/'
const PUBLISHED = 'https://security-cve-api.23120943.workers.dev/'
const MAX_MANIFEST = 64 * 1024
const MAX_INDEX = 5 * 1024 * 1024
const FRESH_MS = 15 * 60 * 1000

let cached: CveReferenceResponse | null = null

const object = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
const text = (value: unknown, limit = 500): string =>
  typeof value === 'string' ? value.trim().slice(0, limit) : ''
const optional = (value: unknown, limit: number): string | null => text(value, limit) || null

function safeLink(value: unknown): string | null {
  if (typeof value !== 'string' || value.length > 2048) return null
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && url.hostname && !url.username && !url.password ? url.href : null
  } catch { return null }
}

function normalizeRecord(value: unknown): CveRecord | null {
  const row = object(value)
  const id = text(row.id, 64)
  const vendorId = text(row.vendorId, 64)
  if (!/^CVE-\d{4}-\d{4,}$/.test(id) || !vendorId) return null
  const listing = object(row.listing)
  const product = object(listing.product)
  const refs = Array.isArray(row.references) ? row.references : []
  const references = refs.map(ref => safeLink(typeof ref === 'string' ? ref : object(ref).url))
    .filter((ref): ref is string => ref !== null).slice(0, 10)
  const cvss = typeof row.cvss === 'number' && Number.isFinite(row.cvss) && row.cvss >= 0 && row.cvss <= 10
    ? Math.round(row.cvss * 10) / 10 : null
  const products = Array.isArray(row.products)
    ? row.products.filter(item => typeof item === 'string' && item.trim()).slice(0, 6).map(item => text(item, 80)).join(', ')
    : ''
  return {
    id, vendorId, title: text(row.title, 300) || id, cvss,
    cvssVersion: optional(row.cvssVersion, 16), kev: Boolean(row.kev),
    published: optional(row.published, 64), cvePublished: optional(row.cvePublished, 64),
    modified: optional(row.modified, 64), activityAt: optional(object(row.change).at, 64),
    productLabel: text(product.label, 300) || products,
    advisory: optional(listing.advisory, 120), source: optional(listing.source, 120),
    impactLabel: optional(listing.impactLabel, 64),
    advisoryUrl: references[0] || 'https://www.cve.org/CVERecord?id=' + id, references,
  }
}

class CveHttpError extends Error {
  readonly status: number
  constructor(status: number) {
    super('CVE Monitor returned HTTP ' + status + '.')
    this.status = status
  }
}

async function readJson(url: string, limit: number, signal: AbortSignal): Promise<Record<string, unknown>> {
  const response = await fetch(url, {
    method: 'GET', credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer',
    cache: 'no-cache', signal,
  })
  if (!response.ok) {
    await response.body?.cancel()
    throw new CveHttpError(response.status)
  }
  if (!response.headers.get('content-type')?.includes('application/json')) throw new Error('Invalid CVE Monitor response.')
  if (Number(response.headers.get('content-length')) > limit || !response.body) {
    await response.body?.cancel()
    throw new Error('CVE Monitor response exceeds the allowed size or is unavailable.')
  }
  const reader = response.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true })
  let size = 0
  let raw = ''
  try {
    for (;;) {
      const { value, done } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > limit) throw new Error('CVE Monitor response exceeds the allowed size.')
      raw += decoder.decode(value, { stream: true })
    }
    raw += decoder.decode()
  } catch (error) {
    await reader.cancel().catch(() => undefined)
    throw error
  } finally { reader.releaseLock() }
  const parsed: unknown = JSON.parse(raw)
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('Invalid CVE Monitor JSON.')
  return object(parsed)
}

export async function fetchBrowserCves(options: { refresh?: boolean; signal?: AbortSignal } = {}): Promise<CveReferenceResponse> {
  options.signal?.throwIfAborted()
  if (!options.refresh && cached?.checkedAt && !cached.stale && Date.now() - Date.parse(cached.checkedAt) < FRESH_MS) {
    return { ...cached, status: 'cached' }
  }
  const controller = new AbortController()
  const abort = () => controller.abort()
  options.signal?.addEventListener('abort', abort, { once: true })
  const timer = setTimeout(abort, 20000)
  try {
    for (let attempt = 0; attempt < 2; attempt++) {
      const manifest = await readJson(PUBLISHED + 'manifest.json', MAX_MANIFEST, controller.signal)
      const release = manifest.release
      if (manifest.schemaVersion !== 1 || typeof release !== 'string' || !/^[a-f0-9]{64}$/.test(release)
        || (manifest.indexBytes != null && (typeof manifest.indexBytes !== 'number' || !Number.isInteger(manifest.indexBytes)
          || manifest.indexBytes <= 0 || manifest.indexBytes > MAX_INDEX))) {
        throw new Error('Invalid or oversized CVE Monitor manifest.')
      }
      const checkedAt = new Date().toISOString()
      if (cached?.release === release) {
        cached = { ...cached, checkedAt, status: 'cached', stale: false, error: null }
        return cached
      }
      let index: Record<string, unknown>
      try {
        index = await readJson(PUBLISHED + 'releases/' + release + '/index.json', MAX_INDEX, controller.signal)
      } catch (error) {
        // A new deployment may remove the release between manifest and index requests.
        if (attempt === 0 && error instanceof CveHttpError && [404, 410].includes(error.status)) continue
        throw error
      }
      if (index.schemaVersion !== 2 || index.release !== release || !Array.isArray(index.records)) {
        throw new Error('Invalid CVE Monitor release index.')
      }
      const records = index.records.map(normalizeRecord).filter((row): row is CveRecord => row !== null)
      if (index.records.length && !records.length) throw new Error('CVE Monitor index contains no valid records.')
      options.signal?.throwIfAborted()
      cached = {
        status: 'fresh', release, schemaVersion: 2, generatedAt: optional(index.generatedAt, 64),
        coverageStart: optional(index.coverageStart, 64), checkedAt, monitorUrl: MONITOR_URL,
        stale: false, error: null, records,
      }
      return cached
    }
    throw new Error('CVE Monitor release unavailable.')
  } catch (error) {
    options.signal?.throwIfAborted()
    const message = controller.signal.aborted ? 'CVE Monitor request timed out.' :
      error instanceof Error ? error.message : 'Unable to retrieve CVE advisory data.'
    if (cached) {
      cached = { ...cached, status: 'stale', stale: true, error: message }
      return cached
    }
    return { status: 'unavailable', release: null, schemaVersion: 2, generatedAt: null,
      coverageStart: null, checkedAt: new Date().toISOString(), monitorUrl: MONITOR_URL,
      stale: false, error: message, records: [] }
  } finally {
    clearTimeout(timer)
    options.signal?.removeEventListener('abort', abort)
  }
}
