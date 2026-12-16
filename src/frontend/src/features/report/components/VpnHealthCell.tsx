import { healthBadgeVariant } from '../presentation/vpnInspector'

export function VpnHealthCell({ health }: { health: unknown }) {
  const normalized = String(health ?? 'unknown').trim().toLowerCase()
  if (normalized === 'healthy') {
    return (
      <span className="fw-vpn-health-dot-wrap">
        <span className="fw-vpn-health-dot" aria-hidden="true" />
        Healthy
      </span>
    )
  }
  return (
    <span className={`fw-badge fw-badge-${healthBadgeVariant(normalized)}`}>
      {normalized.toUpperCase()}
    </span>
  )
}
