import { apiFetch } from '../../api/client'
import type { MigrationPairOption } from '../source/types'

async function fetchMigrationPairs(): Promise<MigrationPairOption[]> {
  const response = await apiFetch('/api/migration/pairs')
  const data: unknown = await response.json()
  if (!response.ok || typeof data !== 'object' || data === null || !('pairs' in data) || !Array.isArray(data.pairs)) {
    throw new Error('Could not load migration targets')
  }
  return data.pairs as MigrationPairOption[]
}

// Browser runtime catalog is immutable during one page lifetime; no customer data.
let browserCatalog: Promise<MigrationPairOption[]> | undefined
export function loadMigrationPairs(cacheForBrowser = false): Promise<MigrationPairOption[]> {
  if (!cacheForBrowser) return fetchMigrationPairs()
  if (!browserCatalog) {
    const pending = fetchMigrationPairs()
    browserCatalog = pending
    void pending.catch(() => { if (browserCatalog === pending) browserCatalog = undefined })
  }
  return browserCatalog
}
