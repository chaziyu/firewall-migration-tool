import type { LifecycleCardData } from '../source/types'

export type TsfSessionInfo = {
  sessionId: string
  filename: string
  totalFiles: number
  skippedCount: number
}

export type TsfUploadResponse = {
  success: boolean
  job_id: string
  filename: string
  error?: string
}

export type TsfProgressResponse = {
  success: boolean
  status: 'running' | 'done' | 'error'
  progress: number
  message: string
  session_id: string
  filename: string
  total_files: number
  skipped_count: number
  error: string
}

export type TsfStatusResponse = {
  success: boolean
  total_files: number
  content_ready: boolean
  content_progress: number
  content_error: string
}

export type TsfTreeFile = {
  rel_path: string
  name: string
  size_bytes: number
  size_human: string
  is_text: boolean
}

export type TsfTreeResponse = {
  success: boolean
  path: string
  dirs: string[]
  files: TsfTreeFile[]
}

export type TsfFileResponse = {
  success: boolean
  rel_path: string
  size_human: string
  is_binary?: boolean
  truncated?: boolean
  total_lines?: number
  total_pages?: number
  page?: number
  lines?: [number, string][]
  error?: string
}

export type TsfFileSearchResponse = {
  success: boolean
  rel_path: string
  matches: { line_number: number; line_text: string }[]
}

export type TsfSearchResult = {
  rel_path: string
  name?: string
  size_human?: string
  line_number?: number
  line_text?: string
}

export type TsfSearchResponse = {
  success: boolean
  mode: 'filename' | 'content'
  results: TsfSearchResult[]
}

export type TsfSmartSearchMatch = {
  File: string
  Line: number
  EndLine?: number
  Text: string
  Context: string
}

export type TsfSmartSearchStats = {
  files: number
  bytes: number
  skipped: number
  limited: boolean
  long_lines: number
}

export type TsfSmartSearchResponse = {
  success: boolean
  query: string
  matches: TsfSmartSearchMatch[]
  stats: TsfSmartSearchStats
}

export type TsfHealthRow = {
  Metric: string
  Value: string
  Status: string
  Source: string
  Line: number | null
  Command: string
  Evidence: string
}

export type TsfHealthResponse = {
  success: boolean
  rows: TsfHealthRow[]
  scanned: number
  skipped: number
  lifecycle: LifecycleCardData | null
  snapshots?: TsfSnapshotGroup[]
}

export type TsfSourceCategory = {
  category: string
  total: number
  files: { path: string; name: string; status: string; observed_range?: { first: string; last: string } | null }[]
  omitted: number
  missing: string[]
  embedded: { command: string; path: string; line: number; status: string }[]
  capture_scan: string
  shortcut: { tab: 'globalprotect' | 'config' | 'evidence'; path: string; query: string; enabled: boolean }
}

export type TsfSourceLogCoverage = {
  success: boolean
  coverage: { file: string; category: string; status: string; first?: string; last?: string; unknown?: number; bytes?: number }[]
  continuation?: string | null
  progress?: TsfScanProgress
}

export type TsfOverviewResponse = { success: boolean; catalog: TsfSourceCategory[] }

export type TsfTimelineEvent = TsfEventRow & { Category: string; Clock: string; 'Clock offset'?: string }
export type TsfScenarioKind = 'globalprotect' | 'config'
export type TsfScenarioRow = TsfEventRow & { fields: Record<string, string> }
export type TsfScenarioResponse = {
  success: boolean
  observations: TsfScenarioRow[]
  uncertain: TsfScenarioRow[]
  coverage: { file: string; count: number; status: string; bytes?: number }[]
  omitted_sources: number
  groups: { identity: string[]; references: { File: string; Line: number }[] }[]
  related?: { basis: string[]; references: { File: string; Line: number }[] }[]
  continuation?: string | null
  progress?: TsfScanProgress
  failures: { event: string; count: number }[]
  failure_gateways: { gateway: string; count: number }[]
  note: string
}
export type TsfTimelineResponse = {
  success: boolean
  events: TsfTimelineEvent[]
  uncertain: TsfTimelineEvent[]
  event_count: number
  uncertain_count: number
  display_limited: boolean
  catalog_omitted: number
  clock_note: string
  continuation?: string | null
  progress?: TsfScanProgress
  coverage: { file: string; category: string; count: number; status: string; bytes?: number; reason?: string }[]
  groups: { category: string; message: string; count: number; first: string; last: string;
    references: { File: string; Line: number; EndLine: number }[] }[]
}

export type TsfScanProgress = {
  sources: number; remaining: number; bytes: number; complete: boolean; omitted: number
}

export type TsfSnapshotSource = { Source: string; Line: number }

export type TsfSnapshotRow = TsfSnapshotSource & {
  Fields: Record<string, string>
  Capture: number
}

export type TsfSnapshotGroup = {
  Kind: string
  Command: string
  Columns: string[]
  Captures: number
  Sources: TsfSnapshotSource[]
  Rows: TsfSnapshotRow[]
  Omitted: number
  Unparsed: number
}

export type TsfNetworkRequest = {
  kind: 'route' | 'vpn' | 'ha'
  address?: string
  router?: string
  source?: string
  identifiers?: Record<string, string>
}

export type TsfNetworkRow = {
  Source: string
  Line: number
  Capture: number
  Command: string
  Fields?: Record<string, string>
  Kind?: string
  'Prefix length'?: number
  'Matched identifiers'?: string[]
  'Peer discrepancy'?: boolean
  Description?: string
  Scope?: string
  Field?: string
  Value?: string
}

export type TsfNetworkResponse = {
  success: boolean
  kind: TsfNetworkRequest['kind']
  rows: TsfNetworkRow[]
  matches: number
  omitted: number
  note?: string
  coverage: { scanned: number; skipped: number; bytes: number; long_lines: number }
}

export type TsfEventRow = TsfSmartSearchMatch & {
  Timestamp: string
  'Level hint': string
  'Level source': 'verified' | 'hint' | 'unknown'
}

export type TsfEventFilters = {
  from_ts: string
  to_ts: string
  levels: string[] | null
  cursor?: string
}

export type TsfEventsSearchResponse = {
  success: boolean
  events: TsfEventRow[]
  continuation?: string | null
  stats: TsfSmartSearchStats & {
    stop_reason: 'complete' | 'result_limit' | 'byte_limit' | 'no_levels' | 'cancelled'
    checkpoint_bytes?: number
    events_examined?: number
    max_results: number
    max_bytes: number
  }
  filters: TsfEventFilters & { query: string; path_filter: string }
  levels: string[]
  hourly_counts: { hour: string; count: number }[]
}

export type TsfConversationEvent = {
  Source: string
  Destination: string
  Flags: string
  Line: number
  Timestamp: string
  Evidence: string
}

export type TsfConversationGroup = {
  File: string
  'Endpoint A': string
  'Endpoint B': string
  'Observed lines': number
  State: string
  Events: TsfConversationEvent[]
}

export type TsfLogRow = {
  File: string
  Line: number
  EndLine?: number
  Timestamp: string
  Level: string
  Category: string
  Event: string
  State: string
  Tunnel: string
  Session: string
  Trace: string
  Source: string
  Destination: string
  Text: string
  Context: string
}

export type TsfLogWindow = { start: string; end: string }

export type TsfLogCoverage = {
  continuation?: string | null
  checkpoint_bytes?: number
  bytes_read: number
  lines_read: number
  events_seen: number
  retained: number
  unknown_timestamps: number
  unknown_excluded: number
  outside_window: number
  first_timestamp: string
  last_timestamp: string
  reasons: string[]
  parser: string
  malformed_rows: number
  oversized_records: number
  complete: boolean
}

export type TsfLogAnalyzeResponse = {
  success: boolean
  scan_id: string
  session_id: string
  total_rows: number
  limited: boolean
  coverage?: TsfLogCoverage
  source_files: string[]
  categories: string[]
  levels: string[]
  category_counts: { category: string; count: number }[]
  vpn_sessions: Record<string, unknown>[]
  findings: Record<string, unknown>[]
  grouped_observations: Record<string, unknown>[]
  trace_groups: Record<string, unknown>[]
  vpn_stages: Record<string, unknown>[]
  capture_summary: Record<string, unknown>[]
  tunnel_summary: Record<string, unknown>[]
  review_checks: Record<string, unknown>[]
  conversations: TsfConversationGroup[]
  timeline_preview: TsfLogRow[]
  raw_preview: { File: string; Line: number; EndLine?: number; Event: string; Text: string }[]
}

export type TsfLogRowsResponse = {
  success: boolean
  total_filtered: number
  page: number
  total_pages: number
  rows: Record<string, unknown>[]
  category_counts: { category: string; count: number }[]
  findings: Record<string, unknown>[]
  grouped_observations: Record<string, unknown>[]
  trace_groups: Record<string, unknown>[]
  vpn_stages: Record<string, unknown>[]
  capture_summary: Record<string, unknown>[]
  tunnel_summary: Record<string, unknown>[]
  review_checks: Record<string, unknown>[]
  conversations: TsfConversationGroup[]
}
