import type { VpnInspectorFinding, VpnInspectorRow } from '../../source/types'
import { cellSummary } from '../reportFormatting'

export type DrawerTab = 'selectors' | 'network' | 'policies' | 'relationships'

export function tunnelRowKey(tunnel: VpnInspectorRow, index = 0): string {
  return `${tunnel.vdom ?? tunnel.scope ?? ''}:${tunnel.name}:${index}`
}

export function healthBadgeVariant(health: string): 'allow' | 'warn' | 'deny' | 'muted' {
  const normalized = health.toLowerCase()
  if (normalized === 'healthy') return 'allow'
  if (normalized === 'warning') return 'warn'
  if (normalized === 'critical') return 'deny'
  return 'muted'
}

export function findingBadgeVariant(severity: string): 'deny' | 'warn' | 'info' {
  const normalized = severity.toLowerCase()
  if (normalized === 'critical') return 'deny'
  if (normalized === 'warning') return 'warn'
  return 'info'
}

export function formatNatLabel(nat: unknown): string {
  if (nat == null) return '—'
  const raw = String(nat).trim().toLowerCase()
  if (raw === 'enable' || raw === 'enabled' || raw === 'true' || raw === '1') return 'SNAT'
  if (raw === 'disable' || raw === 'disabled' || raw === 'false' || raw === '0') return 'Disabled'
  return cellSummary(nat)
}

export function formatStatusLabel(status: unknown): string {
  if (status == null) return '—'
  const raw = String(status).trim().toLowerCase()
  if (raw === 'enable' || raw === 'enabled' || raw === 'true' || raw === '1') return 'Enabled'
  if (raw === 'disable' || raw === 'disabled' || raw === 'false' || raw === '0') return 'Disabled'
  return cellSummary(status)
}

export function groupFindings(findings: VpnInspectorFinding[]) {
  const groups = new Map<string, { code: string; severity: string; items: VpnInspectorFinding[] }>()
  for (const item of findings) {
    const code = String(item.code || 'CHECK')
    const existing = groups.get(code)
    if (existing) {
      existing.items.push(item)
    } else {
      groups.set(code, { code, severity: item.severity, items: [item] })
    }
  }
  return [...groups.values()]
}
