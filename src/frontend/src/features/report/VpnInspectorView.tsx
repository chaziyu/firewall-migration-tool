import { useEffect, useMemo, useRef, useState } from 'react'
import type { VpnInspectorFinding, VpnInspectorRow } from '../source/types'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { tabKeyboard } from '../../components/common/tabKeyboard'
import { cellSummary, asRecord, asRows, estimateColumnWidthPx, type ReportRow } from './reportPresentation'

type DrawerTab = 'selectors' | 'network' | 'policies'

function tunnelRowKey(tunnel: VpnInspectorRow, index = 0): string {
  return `${tunnel.vdom ?? tunnel.scope ?? ''}:${tunnel.name}:${index}`
}

function healthBadgeVariant(health: string): 'allow' | 'warn' | 'deny' | 'muted' {
  const normalized = health.toLowerCase()
  if (normalized === 'healthy') return 'allow'
  if (normalized === 'warning') return 'warn'
  if (normalized === 'critical') return 'deny'
  return 'muted'
}

function findingBadgeVariant(severity: string): 'deny' | 'warn' | 'info' {
  const normalized = severity.toLowerCase()
  if (normalized === 'critical') return 'deny'
  if (normalized === 'warning') return 'warn'
  return 'info'
}

function formatNatLabel(nat: unknown): string {
  if (nat == null) return '—'
  const raw = String(nat).trim().toLowerCase()
  if (raw === 'enable' || raw === 'enabled' || raw === 'true' || raw === '1') return 'SNAT'
  if (raw === 'disable' || raw === 'disabled' || raw === 'false' || raw === '0') return 'Disabled'
  return cellSummary(nat)
}

function formatStatusLabel(status: unknown): string {
  if (status == null) return '—'
  const raw = String(status).trim().toLowerCase()
  if (raw === 'enable' || raw === 'enabled' || raw === 'true' || raw === '1') return 'Enabled'
  if (raw === 'disable' || raw === 'disabled' || raw === 'false' || raw === '0') return 'Disabled'
  return cellSummary(status)
}

function groupFindings(findings: VpnInspectorFinding[]) {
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

function renderHealthCell(healthRaw: unknown) {
  const normalized = String(healthRaw ?? 'unknown').trim().toLowerCase()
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

function VpnTunnelDrawer({
  tunnel,
  index,
  total,
  isPanos,
  activeTab,
  onTabChange,
  onPrevious,
  onNext,
  onClose,
}: {
  tunnel: VpnInspectorRow
  index: number
  total: number
  isPanos: boolean
  activeTab: DrawerTab
  onTabChange: (tab: DrawerTab) => void
  onPrevious?: () => void
  onNext?: () => void
  onClose: () => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const [mobile, setMobile] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 760px)').matches
      : false,
  )

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return
    const media = window.matchMedia('(max-width: 760px)')
    const update = () => setMobile(media.matches)
    media.addEventListener('change', update)
    return () => media.removeEventListener('change', update)
  }, [])

  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    const trigger = typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
    if (mobile && typeof dialog.showModal === 'function') dialog.showModal()
    else if (!mobile && typeof dialog.show === 'function') dialog.show()
    dialog.querySelector<HTMLButtonElement>('[data-close]')?.focus()
    return () => {
      if (typeof dialog.close === 'function' && dialog.open) dialog.close()
      if (trigger?.isConnected) trigger.focus()
    }
  }, [mobile])

  useEffect(() => {
    if (typeof document === 'undefined' || typeof document.addEventListener !== 'function') return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.ctrlKey || event.metaKey || event.altKey) return
      const target = event.target as HTMLElement | null
      const tag = target?.tagName?.toLowerCase()
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) return
      if (event.key === 'ArrowUp' && onPrevious) {
        event.preventDefault()
        onPrevious()
      } else if (event.key === 'ArrowDown' && onNext) {
        event.preventDefault()
        onNext()
      }
    }
    document.addEventListener('keydown', onKeyDown)
    return () => document.removeEventListener('keydown', onKeyDown)
  }, [onPrevious, onNext])

  const phase1 = asRecord(tunnel.phase1)
  const binding = asRecord(tunnel.binding)
  const phase2Rows = asRows(tunnel.phase2)
  const routeRows = asRows(tunnel.routes)
  const policyRows = asRows(tunnel.policies)
  const findings = useMemo(
    () => (Array.isArray(tunnel.findings) ? tunnel.findings : []) as VpnInspectorFinding[],
    [tunnel.findings],
  )
  const findingGroups = useMemo(() => groupFindings(findings), [findings])
  const gateways = asRows(phase1.ike_gateways)

  return (
    <dialog
      ref={ref}
      className={`report-details fw-inspector-drawer fw-vpn-drawer${mobile ? ' report-details-mobile' : ''}`}
      aria-label={`VPN Tunnel: ${tunnel.name}`}
      onCancel={(event) => {
        event.preventDefault()
        onClose()
      }}
      onKeyDown={(event) => {
        if (event.key === 'Escape') {
          event.preventDefault()
          onClose()
        }
      }}
    >
      <div className="finding-inspector-header">
        <div>
          <div className="fw-inspector-eyebrow">Site-to-Site VPN Inspector</div>
          <h3 className="fw-mono">{tunnel.name}</h3>
          <p className="vpn-inspector-detail-sub">
            {tunnel.vpn_mode ?? 'route-based'} · {tunnel.vdom ?? tunnel.scope ?? 'default'} · Peer: {tunnel.remote_gateway ?? '—'}
          </p>
        </div>
        <div className="fw-vpn-drawer-header-right">
          {renderHealthCell(tunnel.health)}
          <button data-close type="button" onClick={onClose} aria-label="Close tunnel inspector">×</button>
        </div>
      </div>

      <div className="report-detail-navigation">
        <button type="button" className="secondary-button button-compact" disabled={!onPrevious} onClick={onPrevious}>
          ← Previous
        </button>
        <button type="button" className="secondary-button button-compact" disabled={!onNext} onClick={onNext}>
          Next →
        </button>
        <span className="fw-vpn-drawer-counter">{index + 1} of {total}</span>
        <span className="fw-drawer-key-hint">↑ / ↓ step · Esc close</span>
      </div>

      <div className="finding-inspector-content" tabIndex={0}>
        <div className="fw-vpn-findings-box">
          {!findings.length ? (
            <p className="vpn-inspector-ok">No misconfigurations detected across all 4 tunnel layers.</p>
          ) : (
            findingGroups.map((grp) => {
              if (grp.items.length === 1) {
                const finding = grp.items[0]
                return (
                  <div key={grp.code} className="vpn-inspector-finding-item">
                    <span className={`fw-badge fw-badge-${findingBadgeVariant(finding.severity)}`}>
                      {finding.severity.toUpperCase()}
                    </span>
                    <span className="fw-cell-mono">{finding.code}</span>
                    <span>{finding.message}</span>
                  </div>
                )
              }
              const summaryText = grp.code === 'ACCIDENTAL_NAT'
                ? `Accidental NAT detected on ${grp.items.length} referencing policies`
                : `${grp.code} detected (${grp.items.length} occurrences)`
              return (
                <details key={grp.code} className="fw-vpn-finding-group">
                  <summary className="fw-vpn-finding-group-summary">
                    <span className={`fw-badge fw-badge-${findingBadgeVariant(grp.severity)}`}>
                      {grp.severity.toUpperCase()}
                    </span>
                    <span className="fw-cell-mono">{grp.code}</span>
                    <span>{summaryText}</span>
                    <span className="fw-vpn-finding-toggle-label">View</span>
                  </summary>
                  <ul className="fw-vpn-finding-group-list">
                    {grp.items.map((item, idx) => (
                      <li key={`${item.code}-${idx}`}>{item.message}</li>
                    ))}
                  </ul>
                </details>
              )
            })
          )}
        </div>

        <nav className="fw-tablist fw-vpn-drawer-tabs" role="tablist" aria-label="Tunnel inspection layers" onKeyDown={tabKeyboard}>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'selectors'}
            className={`fw-tab-btn${activeTab === 'selectors' ? ' active' : ''}`}
            onClick={() => onTabChange('selectors')}
          >
            Phase 1 &amp; 2 Selectors ({phase2Rows.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'network'}
            className={`fw-tab-btn${activeTab === 'network' ? ' active' : ''}`}
            onClick={() => onTabChange('network')}
          >
            Interface &amp; Routing ({routeRows.length})
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === 'policies'}
            className={`fw-tab-btn${activeTab === 'policies' ? ' active' : ''}`}
            onClick={() => onTabChange('policies')}
          >
            Firewall Policies ({policyRows.length})
          </button>
        </nav>

        {activeTab === 'selectors' && (
          <div className="fw-vpn-drawer-section" role="tabpanel" aria-label="Phase 1 and 2 Selectors">
            <section className="fw-card">
              {isPanos ? (
                <>
                  <dl className="vpn-inspector-kv">
                    <div><dt>IPSec Crypto Profile</dt><dd>{cellSummary(phase1.ipsec_crypto_profile)}</dd></div>
                    <div><dt>ESP Encryption</dt><dd>{cellSummary(phase1.ipsec_esp_encryption)}</dd></div>
                    <div><dt>ESP Authentication</dt><dd>{cellSummary(phase1.ipsec_esp_authentication)}</dd></div>
                    <div><dt>IPSec DH Group</dt><dd>{cellSummary(phase1.ipsec_dh_group)}</dd></div>
                  </dl>
                  {gateways.length > 0 && (
                    <div className="fw-vpn-drawer-subtable-wrap">
                      <table className="vpn-inspector-subtable">
                        <thead>
                          <tr>
                            <th>IKE Gateway</th><th>IKE Version</th><th>Peer</th><th>Local Interface</th><th>IKE Crypto</th><th>DH Groups</th>
                          </tr>
                        </thead>
                        <tbody>
                          {gateways.map((gw, idx) => (
                            <tr key={idx}>
                              <td className="fw-cell-mono">{cellSummary(gw.name)}</td>
                              <td>{cellSummary(gw.ike_version)}</td>
                              <td className="fw-cell-mono">{cellSummary(gw.peer_address)}</td>
                              <td className="fw-cell-mono">{cellSummary(gw.local_interface)}</td>
                              <td>{cellSummary(gw.ike_crypto_profile)} ({cellSummary(gw.ike_crypto_encryption)})</td>
                              <td>{cellSummary(gw.ike_crypto_dh)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </>
              ) : (
                <dl className="vpn-inspector-kv">
                  <div><dt>IKE Version</dt><dd>{cellSummary(phase1.ike_version)}</dd></div>
                  <div><dt>Remote Gateway</dt><dd className="fw-cell-mono">{cellSummary(phase1.remote_gateway)}</dd></div>
                  <div><dt>Local Interface</dt><dd className="fw-cell-mono">{cellSummary(phase1.interface)}</dd></div>
                  <div><dt>Phase 1 Proposal</dt><dd>{cellSummary(phase1.proposal)}</dd></div>
                  <div><dt>Phase 1 DH Groups</dt><dd>{cellSummary(phase1.dh_groups)}</dd></div>
                  <div><dt>DPD / NAT-T</dt><dd>{cellSummary(phase1.dpd)} / {cellSummary(phase1.nattraversal)}</dd></div>
                </dl>
              )}
            </section>

            {phase2Rows.length > 0 ? (
              <div className="fw-vpn-drawer-subtable-wrap">
                <table className="vpn-inspector-subtable">
                  <thead>
                    <tr>
                      <th>Phase 2 / Proxy ID</th><th>Local Selector</th><th>Remote Selector</th>
                      {!isPanos && <><th>Proposal</th><th>PFS / DH</th></>}
                      {isPanos && <><th>Protocol</th><th>Ports</th></>}
                    </tr>
                  </thead>
                  <tbody>
                    {phase2Rows.map((p2, idx) => (
                      <tr key={idx}>
                        <td className="fw-cell-mono">{cellSummary(p2.name)}</td>
                        <td className="fw-cell-mono">{cellSummary(p2.local_selector)}</td>
                        <td className="fw-cell-mono">{cellSummary(p2.remote_selector)}</td>
                        {!isPanos && <><td>{cellSummary(p2.proposal)}</td><td>{cellSummary(p2.pfs)} / {cellSummary(p2.dh_groups)}</td></>}
                        {isPanos && <><td>{cellSummary(p2.protocol)}</td><td>{cellSummary(p2.local_port)} → {cellSummary(p2.remote_port)}</td></>}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="vpn-inspector-muted">No Phase 2 selectors / Proxy IDs configured.</p>
            )}
          </div>
        )}

        {activeTab === 'network' && (
          <div className="fw-vpn-drawer-section" role="tabpanel" aria-label="Interface and Routing">
            <section className="fw-card">
              <dl className="vpn-inspector-kv">
                <div><dt>Tunnel Interface</dt><dd className="fw-cell-mono">{cellSummary(binding.tunnel_interface)}</dd></div>
                <div><dt>Tunnel IP</dt><dd className="fw-cell-mono">{cellSummary(binding.tunnel_ip)}</dd></div>
                <div><dt>Zones</dt><dd>{Array.isArray(binding.zones) && binding.zones.length ? binding.zones.join(', ') : 'None bound'}</dd></div>
                <div><dt>Virtual Router / VRF</dt><dd>{cellSummary(binding.virtual_router)}</dd></div>
                {!isPanos && <div><dt>Underlying Port</dt><dd>{cellSummary(binding.underlying_interface)}</dd></div>}
                {!isPanos && <div><dt>Interface Status</dt><dd>{cellSummary(binding.interface_status)}</dd></div>}
              </dl>
            </section>

            {routeRows.length > 0 ? (
              <div className="fw-vpn-drawer-subtable-wrap">
                <table className="vpn-inspector-subtable">
                  <thead>
                    <tr><th>Route</th><th>Destination</th><th>Gateway</th><th>Device</th><th>Distance</th></tr>
                  </thead>
                  <tbody>
                    {routeRows.map((rt, idx) => (
                      <tr key={idx}>
                        <td>{cellSummary(rt.route_id)}</td>
                        <td className="fw-cell-mono">{cellSummary(rt.destination)}</td>
                        <td className="fw-cell-mono">{cellSummary(rt.gateway)}</td>
                        <td className="fw-cell-mono">{cellSummary(rt.device)}</td>
                        <td>{cellSummary(rt.distance)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="vpn-inspector-muted">No static routes target this tunnel interface.</p>
            )}
          </div>
        )}

        {activeTab === 'policies' && (
          <div className="fw-vpn-drawer-section" role="tabpanel" aria-label="Firewall Policies">
            {policyRows.length > 0 ? (
              <div className="fw-vpn-drawer-subtable-wrap">
                <table className="vpn-inspector-subtable">
                  <thead>
                    <tr>
                      <th>{isPanos ? 'Rule' : 'Policy'}</th>
                      <th>Source Zone / Intf</th>
                      <th>Dest Zone / Intf</th>
                      <th>Source</th>
                      <th>Destination</th>
                      <th>Action</th>
                      <th>{isPanos ? 'Disabled' : 'NAT / Status'}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {policyRows.map((pol, idx) => (
                      <tr key={idx}>
                        <td>{cellSummary(pol.name ?? pol.policy_id)}</td>
                        <td>{cellSummary(pol.from_zones ?? pol.srcintf)}</td>
                        <td>{cellSummary(pol.to_zones ?? pol.dstintf)}</td>
                        <td>{cellSummary(pol.source ?? pol.srcaddr)}</td>
                        <td>{cellSummary(pol.destination ?? pol.dstaddr)}</td>
                        <td>{cellSummary(pol.action)}</td>
                        <td>
                          {isPanos ? (
                            cellSummary(pol.disabled)
                          ) : (
                            <span className="fw-vpn-nat-status">
                              {formatNatLabel(pol.nat)} / {formatStatusLabel(pol.status)}
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="vpn-inspector-muted">No policies reference this tunnel interface or its zones.</p>
            )}
          </div>
        )}
      </div>
    </dialog>
  )
}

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
      label: 'Health',
      widthPx: estimateColumnWidthPx('health', tunnelRows, { label: 'Health', getValue: (t) => t.health ?? 'unknown' }),
      widthKind: 'short',
      cellText: (t) => String(t.health ?? 'unknown'),
      renderCell: (t) => renderHealthCell(t.health),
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
        rows={tunnels}
        columns={columns}
        rowKey={tunnelRowKey}
        rowHeight={30}
        wrapRows={false}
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
