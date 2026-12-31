// Auto-generated from FastAPI app.openapi() by scripts/build/generate_openapi.py.
// Do not edit manually.

export interface ChatPayload {
  [key: string]: unknown;
}

export interface ConversionPatchRequest {
  options?: Record<string, unknown> | null;
  revision: number;
  scope?: string | null;
}

export interface ConversionStartRequest {
  evidence_id?: string | null;
  options?: Record<string, unknown> | null;
  pair: string;
  scope?: string;
  source?: Record<string, unknown> | null;
  source_digest?: string | null;
  source_id?: string | null;
  source_name?: string | null;
}

export interface DiagnosticRequest {
  evidence_id?: string | null;
  source?: Record<string, unknown> | null;
  source_digest?: string | null;
  source_name?: string | null;
  source_vendor?: string;
  [key: string]: unknown;
}

export interface FmcExcelRequest {
  backup_id: string;
  backup_revision_token?: string | null;
  excel_profile?: string;
}

export interface FmcRevisionRequest {
  backup_id: string;
  backup_revision_token?: string | null;
}

export interface FmcSectionRequest {
  backup_id: string;
  backup_revision_token?: string | null;
  page?: Record<string, unknown> | null;
  section: string;
}

export interface FmcSelectRequest {
  archive_id: string;
  backup_id: string;
  cli_member?: string | null;
  revision: string;
}

export interface HTTPValidationError {
  detail?: Array<ValidationError>;
}

export interface SimulatorRequest {
  evidence_id?: string | null;
  source?: Record<string, unknown> | null;
  source_digest?: string | null;
  source_name?: string | null;
  source_vendor?: string;
  [key: string]: unknown;
}

export interface SourcePayload {
  evidence_id?: string | null;
  source?: Record<string, unknown> | null;
  source_digest?: string | null;
  source_name?: string | null;
  source_vendor?: string | null;
  [key: string]: unknown;
}

export interface TsfPayload {
  session_id?: string;
  [key: string]: unknown;
}

export interface ValidationError {
  ctx?: Record<string, unknown>;
  input?: unknown;
  loc: Array<string | number>;
  msg: string;
  type: string;
}

export type ApiPath =
  | '/'
  | '/api/capabilities'
  | '/api/chat'
  | '/api/chat/credentials'
  | '/api/chat/model'
  | '/api/checkpoint-backup/open-local'
  | '/api/checkpoint-backup/upload'
  | '/api/collection/collect'
  | '/api/collection/discover'
  | '/api/collection/snapshot/import'
  | '/api/collection/test'
  | '/api/conversion'
  | '/api/conversion/pairs'
  | '/api/conversion/{conversion_id}'
  | '/api/conversion/{conversion_id}/cli'
  | '/api/conversion/{conversion_id}/export'
  | '/api/conversion/{conversion_id}/result'
  | '/api/extract/excel'
  | '/api/fg/where-used'
  | '/api/fmc-backup/audit'
  | '/api/fmc-backup/excel'
  | '/api/fmc-backup/open-local'
  | '/api/fmc-backup/operation'
  | '/api/fmc-backup/operation/{token}'
  | '/api/fmc-backup/overview'
  | '/api/fmc-backup/section'
  | '/api/fmc-backup/select'
  | '/api/fmc-backup/upload'
  | '/api/fmc-backup/{token}'
  | '/api/fortigate/portable-cli'
  | '/api/lifecycle'
  | '/api/pa/where-used'
  | '/api/preview'
  | '/api/preview/section'
  | '/api/reference/cves'
  | '/api/session/close'
  | '/api/session/reset'
  | '/api/session/touch'
  | '/api/source-objects/analysis'
  | '/api/source/audit'
  | '/api/source/config-diff'
  | '/api/source/exposure-probe'
  | '/api/source/overview'
  | '/api/source/packet-trace'
  | '/api/source/pm-lookup'
  | '/api/source/pm-lookup/export'
  | '/api/source/policy-lookup'
  | '/api/source/route-lookup'
  | '/api/source/sanitize'
  | '/api/source/ssl-to-ipsec'
  | '/api/source/where-used'
  | '/api/tsf/configuration'
  | '/api/tsf/configuration/compare'
  | '/api/tsf/configuration/open'
  | '/api/tsf/coverage'
  | '/api/tsf/download'
  | '/api/tsf/events/search'
  | '/api/tsf/file'
  | '/api/tsf/file/search'
  | '/api/tsf/files'
  | '/api/tsf/health'
  | '/api/tsf/health/export'
  | '/api/tsf/logs/analyze'
  | '/api/tsf/logs/export'
  | '/api/tsf/logs/rows'
  | '/api/tsf/network/investigate'
  | '/api/tsf/open-local'
  | '/api/tsf/overview'
  | '/api/tsf/progress/{job_id}'
  | '/api/tsf/scenario'
  | '/api/tsf/search'
  | '/api/tsf/session/{session_id}'
  | '/api/tsf/smart-search'
  | '/api/tsf/status'
  | '/api/tsf/tac/export'
  | '/api/tsf/tac/preflight'
  | '/api/tsf/timeline'
  | '/api/tsf/tree'
  | '/api/tsf/upload'
  | '/api/update/cancel-shutdown'
  | '/api/update/prepare-shutdown'
  | '/api/vendors'
  | '/assets/{filename}'
  | '/favicon.ico'
  | '/favicon.svg'
  | '/fonts/{filename}'
  | '/theme-init.js'
;
