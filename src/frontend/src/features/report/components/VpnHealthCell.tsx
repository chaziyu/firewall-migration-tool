import { StatusText } from '../../../components/common/StatusText'
import { inventoryDisplayText } from '../reportFormatting'
import { healthBadgeVariant } from '../presentation/vpnInspector'

export function VpnHealthCell({ health }: { health: unknown }) {
  const normalized = String(health ?? 'unknown').trim().toLowerCase() || 'unknown'
  return <StatusText tone={healthBadgeVariant(normalized)}>{inventoryDisplayText('health', normalized, 'vpn_inspector')}</StatusText>
}
