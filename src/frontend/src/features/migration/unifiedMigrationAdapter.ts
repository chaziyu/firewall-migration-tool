export {
  type UnifiedFieldRole,
  type UnifiedMatchField,
  type UnifiedMappingColumn,
  type UnifiedMappingRow,
  type UnifiedScopeFamily,
  type UnifiedResultItem,
  type UnifiedSummaryFamily,
  type UnifiedExcludedReason,
  type UnifiedDownloadItem,
  type UnifiedPreparedState,
  type UnifiedConversionResult,
  type UnifiedPairMeta,
  UNIFIED_PAIR_CATALOG,
} from './adapters/contracts'

export { groupUnifiedFields } from './adapters/normalization'
export { executeUnifiedConversion, prepareUnifiedMigration } from './adapters/registry'
