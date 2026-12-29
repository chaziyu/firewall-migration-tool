import type { ReportRow } from '../reportFormatting.ts'

function record(value: unknown): Record<string, unknown> {
  return value != null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
}

function values(value: unknown): string[] {
  if (Array.isArray(value)) return value.flatMap(values)
  if (typeof value === 'string' || typeof value === 'number') return String(value).trim() ? [String(value).trim()] : []
  const node = record(value)
  const child = node.member ?? node['#text']
  return child == null ? [] : values(child)
}

/** Display only identification evidence explicitly present in the parsed application. */
export function applicationIdentification(row: ReportRow): { identification: string | null; protocol_port: string | null } {
  const defaults = record(row.default)
  const methods: string[] = []
  const selectors: string[] = []
  for (const [key, label] of [
    ['ident-by-ip-protocol', 'IP protocol'], ['port', 'Port'],
    ['ident-by-icmp-type', 'ICMP type'], ['ident-by-icmp6-type', 'ICMPv6 type'],
  ]) {
    const reported = values(defaults[key])
    if (reported.length) {
      methods.push(label)
      selectors.push(...reported)
    }
  }
  if (Object.keys(record(row.signature)).length) methods.push('Signature')
  return { identification: methods.length ? methods.join(', ') : null, protocol_port: selectors.length ? selectors.join(', ') : null }
}
