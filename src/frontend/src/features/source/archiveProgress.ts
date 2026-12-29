export type ArchiveProgress = {
  progress: number | null
  message: string
  indeterminate?: boolean
  kind?: 'open' | 'read'
  cancelling?: boolean
}

const stages: Record<string, string> = {
  starting: 'Preparing local engine…',
  mounting: 'Opening backup…',
  uploading: 'Opening backup…',
  indexing: 'Discovering firewalls…',
  reading: 'Reading selected firewall…',
  extracting: 'Extracting configuration…',
  selected_artifacts_and_database: 'Mapping configuration…',
  mapping: 'Mapping configuration…',
  native_mapping_and_snapshot: 'Mapping configuration…',
  revision_links: 'Resolving configuration references…',
  lina_and_cleanup: 'Reading archived CLI and metadata…',
  manager_metadata: 'Resolving configuration references…',
  derived_views: 'Resolving configuration references…',
  inventory_and_validation: 'Preparing report…',
  'preparing preview': 'Preparing report…',
}

export function normalizeFmcProgress(stage: string, fraction: number | null): ArchiveProgress {
  const measured = typeof fraction === 'number' && Number.isFinite(fraction) && fraction >= 0 && fraction <= 1
  return {
    progress: measured && stage in stages ? fraction : null,
    indeterminate: !measured || !(stage in stages),
    message: stages[stage] ?? 'Processing FMC archive…',
  }
}
