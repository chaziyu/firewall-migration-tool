import type { SanitizeMode, SanitizeRequestOptions, SanitizeResponse } from '../source/types'

export const SANITIZE_MODES = [
  { id: 'secrets_only', label: 'Secrets Only', description: 'Credentials & keys' },
  { id: 'identifiers_only', label: 'Identifiers', description: 'Secrets, names & comments' },
  { id: 'full_anonymize', label: 'Full Anonymization', description: 'Identity & IPv4 remapping' },
] as const satisfies readonly { id: SanitizeMode; label: string; description: string }[]

export function sanitizeModeLabel(mode: SanitizeMode): string {
  return SANITIZE_MODES.find(item => item.id === mode)?.label ?? mode
}

export function sanitizePresetOptions(mode: SanitizeMode, keywords: string): SanitizeRequestOptions {
  return {
    mode,
    shift_private_ips: mode === 'full_anonymize',
    mask_comments: mode !== 'secrets_only',
    custom_keywords: mode === 'secrets_only' ? '' : keywords,
  }
}

export function safeDiffLine(line: string): string {
  if (line.startsWith('--- ')) return '--- Original configuration'
  if (line.startsWith('+++ ')) return '+++ Sanitized configuration'
  if (line.startsWith('-')) return '− [Original line hidden]'
  if (line.startsWith(' ')) return '  [Context hidden]'
  if (line.startsWith('+')) return line
  const hunk = line.match(/^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@/)
  if (hunk) return hunk[0]
  return '[Original context hidden]'
}

export function exportFilename(result: Pick<SanitizeResponse, 'mode' | 'vendor' | 'output_filename'>): string {
  if (result.mode === 'secrets_only') return result.output_filename
  const ext = result.vendor === 'palo_alto' ? '.xml' : result.vendor === 'cisco_asa' ? '.cfg' : '.conf'
  return `config_sanitized${ext}`
}

