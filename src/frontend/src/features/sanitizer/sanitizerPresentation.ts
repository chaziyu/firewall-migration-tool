import type { SanitizeResponse } from '../source/types'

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
  if (result.mode !== 'full_anonymize') return result.output_filename
  const ext = result.vendor === 'palo_alto' ? '.xml' : result.vendor === 'cisco_asa' ? '.cfg' : '.conf'
  return `config_sanitized${ext}`
}

