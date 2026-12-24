import { useState } from 'react'
import type { VpnInspectorRow } from '../source/types'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { estimateColumnWidthPx } from './presentation/columns'
import type { ReportRow } from './reportFormatting'
import { VpnHealthCell } from './components/VpnHealthCell'
import { VpnTunnelDrawer } from './components/VpnTunnelDrawer'
import { tunnelRowKey, type DrawerTab } from './presentation/vpnInspector'

export function VpnInspectorView({
  rows,
  vendor,
  initialSelectedName = '',
}: {
  rows: Record<string, unknown>[]
  vendor?: string
  initialSelectedName?: string
}) {
  const tunnels = rows as VpnInspectorRow[]
  const [selectedIndex, setSelectedIndex] = useState<number>(() => {
    if (!initialSelectedName) return -1
    return tunnels.findIndex((item) => item.name === initialSelectedName)
  })
  const [drawerTab, setDrawerTab] = useState<DrawerTab>('selectors')

  if (!tunnels.length) {
    return (
      <div className="vpn-inspector-empty">
        <p>No site-to-site IPsec tunnels matched the current filter.</p>
      </div>
    )
  }

  const isPanos = vendor === 'palo_alto'
  const showScopeCol = isPanos
    ? tunnels.some((t) => t.scope != null && t.scope !== '')
    : tunnels.some((t) => t.vdom != null && String(t.vdom).trim().toLowerCase() !== 'root')

  const activeIndex = selectedIndex >= 0 && selectedIndex < tunnels.length ? selectedIndex : -1
  const active = activeIndex >= 0 ? tunnels[activeIndex] : null

  const tunnelRows = tunnels as unknown as ReportRow[]
  const columns: DataTableColumn<VpnInspectorRow>[] = [
    {
      key: 'name',
      label: 'Tunnel',
      widthPx: estimateColumnWidthPx('name', tunnelRows, { label: 'Tunnel', getValue: (t) => t.name || '—' }),
      widthKind: 'identity',
      mono: true,
      cellText: (t) => t.name || '—',
    },
    {
      key: 'health',
      label: 'Config health',
      headerTitle: 'Configuration checks only; live tunnel state is not verified',
      widthPx: estimateColumnWidthPx('health', tunnelRows, { label: 'Config health', flatStatus: true, getValue: (t) => t.health ?? 'unknown' }),
      widthKind: 'short',
      cellText: (t) => String(t.health ?? 'unknown'),
      renderCell: (t) => <VpnHealthCell health={t.health} />,
    },
    ...(showScopeCol
      ? [{
          key: isPanos ? 'scope' : 'vdom',
          label: isPanos ? 'Scope' : 'VDOM',
          widthPx: estimateColumnWidthPx(isPanos ? 'scope' : 'vdom', tunnelRows, { label: isPanos ? 'Scope' : 'VDOM', getValue: (t) => t.vdom ?? t.scope ?? '—' }),
          widthKind: 'short' as const,
          cellText: (t: VpnInspectorRow) => String(t.vdom ?? t.scope ?? '—'),
          isMuted: (t: VpnInspectorRow) => (t.vdom ?? t.scope) == null,
        }]
      : []),
    {
      key: 'remote_gateway',
      label: 'Peer Gateway',
      widthPx: estimateColumnWidthPx('remote_gateway', tunnelRows, { label: 'Peer Gateway', getValue: (t) => t.remote_gateway ?? '—' }),
      mono: true,
      cellText: (t) => t.remote_gateway ?? '—',
      isMuted: (t) => t.remote_gateway == null,
    },
    {
      key: 'ike_version',
      label: 'IKE',
      widthPx: estimateColumnWidthPx('ike_version', tunnelRows, { label: 'IKE', getValue: (t) => (t.ike_version ? `v${t.ike_version}` : '—') }),
      widthKind: 'short',
      cellText: (t) => (t.ike_version ? `v${t.ike_version}` : '—'),
      isMuted: (t) => t.ike_version == null,
    },
    {
      key: 'tunnel_interface',
      label: 'Tunnel Interface',
      widthPx: estimateColumnWidthPx('interface', tunnelRows, { label: 'Tunnel Interface', getValue: (t) => t.tunnel_interface ?? 'Unbound' }),
      mono: true,
      cellText: (t) => t.tunnel_interface ?? 'Unbound',
      isMuted: (t) => t.tunnel_interface == null,
    },
    {
      key: 'zones',
      label: 'Zones',
      widthPx: estimateColumnWidthPx('zones', tunnelRows, { label: 'Zones', getValue: (t) => (Array.isArray(t.zones) && t.zones.length ? t.zones.join(', ') : '—') }),
      cellText: (t) => (Array.isArray(t.zones) && t.zones.length ? t.zones.join(', ') : '—'),
      isMuted: (t) => !Array.isArray(t.zones) || t.zones.length === 0,
    },
    {
      key: 'phase2_count',
      label: 'Phase 2',
      widthPx: estimateColumnWidthPx('phase2_count', tunnelRows, { label: 'Phase 2', getValue: (t) => t.phase2_count ?? 0 }),
      widthKind: 'short',
      cellText: (t) => String(t.phase2_count ?? 0),
    },
    {
      key: 'route_count',
      label: 'Routes',
      widthPx: estimateColumnWidthPx('route_count', tunnelRows, { label: 'Routes', getValue: (t) => t.route_count ?? 0 }),
      widthKind: 'short',
      cellText: (t) => String(t.route_count ?? 0),
    },
    {
      key: 'policy_count',
      label: 'Policies',
      widthPx: estimateColumnWidthPx('policy_count', tunnelRows, { label: 'Policies', getValue: (t) => t.policy_count ?? 0 }),
      widthKind: 'short',
      cellText: (t) => String(t.policy_count ?? 0),
    },
    {
      key: 'finding_count',
      label: 'Checks',
      widthPx: estimateColumnWidthPx('finding_count', tunnelRows, { label: 'Checks', getValue: (t) => t.finding_count ?? 0 }),
      widthKind: 'short',
      cellText: (t) => String(t.finding_count ?? 0),
    },
  ]

  return (
    <div className="vpn-inspector">
      <DataTable
        layout="fill"
        rows={tunnels}
        columns={columns}
        rowKey={tunnelRowKey}
        resizable
        selectedRow={active}
        onRowClick={(_row, idx) => setSelectedIndex(idx)}
        ariaLabel="Site-to-site IPsec tunnels"
        wrapClassName="report-table-wrap"
        tableClassName="report-table fw-table"
      />

      {active && (
        <VpnTunnelDrawer
          tunnel={active}
          index={activeIndex}
          total={tunnels.length}
          isPanos={isPanos}
          activeTab={drawerTab}
          onTabChange={setDrawerTab}
          onPrevious={activeIndex > 0 ? () => setSelectedIndex(activeIndex - 1) : undefined}
          onNext={activeIndex < tunnels.length - 1 ? () => setSelectedIndex(activeIndex + 1) : undefined}
          onClose={() => setSelectedIndex(-1)}
        />
      )}
    </div>
  )
}
