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
}

export type TsfEventRow = TsfSmartSearchMatch & {
  Timestamp: string
  'Level hint': string
}

export type TsfEventsSearchResponse = {
  success: boolean
  events: TsfEventRow[]
  stats: TsfSmartSearchStats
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

export type TsfLogAnalyzeResponse = {
  success: boolean
  scan_id: string
  session_id: string
  total_rows: number
  limited: boolean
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
  raw_preview: { File: string; Line: number; Event: string; Text: string }[]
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
