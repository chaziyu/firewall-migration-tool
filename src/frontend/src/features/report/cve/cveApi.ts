import { fetchBrowserCves } from './browserCves'
import { apiFetch } from '../../../api/client'

export interface CveRecord {
  id: string
  vendorId: string
  title: string
  cvss: number | null
  cvssVersion: string | null
  kev: boolean
  published: string | null
  cvePublished: string | null
  modified: string | null
  activityAt: string | null
  productLabel: string
  advisory: string | null
  source: string | null
  impactLabel: string | null
  advisoryUrl: string
  references: string[]
}

export interface CveReferenceResponse {
  status: 'fresh' | 'cached' | 'stale' | 'unavailable'
  release: string | null
  schemaVersion: number
  generatedAt: string | null
  coverageStart: string | null
  checkedAt: string | null
  monitorUrl: string
  stale: boolean
  error: string | null
  records: CveRecord[]
}

export async function fetchReferenceCves(
  options: { refresh?: boolean; signal?: AbortSignal } = {},
): Promise<CveReferenceResponse> {
  if (import.meta.env.VITE_BROWSER_RUNTIME === '1') return fetchBrowserCves(options)
  const query = options.refresh ? '?refresh=1' : ''
  const response = await apiFetch(`/api/reference/cves${query}`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal: options.signal,
  })
  if (!response.ok) {
    throw new Error(`Unable to load CVE advisory data (HTTP ${response.status}).`)
  }
  const contentType = response.headers.get('content-type') || ''
  if (!contentType.includes('application/json')) {
    throw new Error('CVE advisory endpoint returned an unexpected response format.')
  }
  return (await response.json()) as CveReferenceResponse
}
