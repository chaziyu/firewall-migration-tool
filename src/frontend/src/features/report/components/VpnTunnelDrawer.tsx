import { useEffect, useMemo } from 'react'
import { Button } from '../../../components/common/Button'
import type { VpnInspectorFinding, VpnInspectorRow } from '../../source/types'
import { useInspectorDialog } from '../../../components/common/useInspectorDialog'
import drawerStyles from '../../../components/common/InspectorDrawer.module.css'
import { PropertyTable } from '../../../components/common/PropertyTable'
import { TabBar } from '../../../components/templates/TabBar'
import { asRecord, asRows, cellSummary, inventoryDisplayText } from '../reportFormatting'
import {
  findingBadgeVariant,
  formatNatLabel,
  formatStatusLabel,
  groupFindings,
  type DrawerTab,
} from '../presentation/vpnInspector'
import { VpnHealthCell } from './VpnHealthCell'
import { RelationshipViewer } from '../relationships/RelationshipViewer'
import { vpnRelationships } from '../relationships/model'

export function VpnTunnelDrawer({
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
  const { mobile, resizing, dialogProps, resizeHandleProps } = useInspectorDialog({
    onClose,
    resetKey: `${tunnel.vdom ?? tunnel.scope ?? ''}:${tunnel.name}`,
    defaultWidth: 1000,
    minWidth: 620,
    maxWidth: 1100,
    contentSelector: '.finding-inspector-content',
  })

  useEffect(() => {
    if (typeof document === 'undefined' || typeof document.addEventListener !== 'function') return
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return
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
      {...dialogProps}
      className={`report-details fw-inspector-drawer fw-vpn-drawer${mobile ? ' report-details-mobile' : ''}${resizing ? ` ${drawerStyles.resizing}` : ''}`}
      aria-label={`VPN Tunnel: ${tunnel.name}`}
    >
      {resizeHandleProps && <button {...resizeHandleProps} className={drawerStyles.resizeHandle} />}
      <div className="finding-inspector-header">
        <div>
          <div className="fw-inspector-eyebrow">Site-to-Site VPN Inspector</div>
          <h3>{tunnel.name}</h3>
          <p className="vpn-inspector-detail-sub">
            {tunnel.vpn_mode ?? 'route-based'} · {tunnel.vdom ?? tunnel.scope ?? 'default'} · Peer: {tunnel.remote_gateway ?? '—'}
          </p>
        </div>
        <div className="fw-vpn-drawer-header-right">
          <VpnHealthCell health={tunnel.health} />
          <Button data-close type="button" variant="secondary" size="compact" iconOnly onClick={onClose} aria-label="Close tunnel inspector" title="Close (Esc)">×</Button>
        </div>
      </div>

      <div className="report-detail-navigation">
        <button type="button" className="secondary-button button-compact" disabled={!onPrevious} onClick={onPrevious}>
          ← Previous
        </button>
        <button type="button" className="secondary-button button-compact" disabled={!onNext} onClick={onNext}>
          Next →
        </button>
        <span className="fw-vpn-drawer-counter">{index + 1} of {total} tunnels</span>
        <span className="fw-drawer-key-hint">↑ / ↓ step · Esc close</span>
      </div>

      <div className="finding-inspector-content" tabIndex={0}>
      <details data-preserve-open className="fw-vpn-findings-box" key={`${tunnel.vdom ?? tunnel.scope ?? ''}:${tunnel.name}`} open={findings.length > 0}>
        <summary>Findings ({findings.length})</summary>
        <div className="fw-vpn-findings-list">
          {!findings.length ? (
            <p className="vpn-inspector-ok">No misconfigurations detected across all 4 tunnel layers.</p>
          ) : (
            findingGroups.map((grp) => {
              if (grp.items.length === 1) {
                const finding = grp.items[0]
                return (
                  <div key={grp.code} className="vpn-inspector-finding-item">
                    <span className={`inventory-tone-${findingBadgeVariant(finding.severity) === 'info' ? 'muted' : findingBadgeVariant(finding.severity)}`}>
                      {inventoryDisplayText('severity', finding.severity, 'vpn_inspector')}
                    </span>
                    <strong title={finding.code}>{finding.code.replaceAll('_', ' ').toLowerCase()}</strong>
                    <span>{finding.message}</span>
                  </div>
                )
              }
              const summaryText = grp.code === 'ACCIDENTAL_NAT'
                ? `Accidental NAT detected on ${grp.items.length} referencing policies`
                : `${grp.items.length} occurrences detected`
              return (
                <details key={grp.code} className="fw-vpn-finding-group">
                  <summary className="fw-vpn-finding-group-summary">
                    <span className={`inventory-tone-${findingBadgeVariant(grp.severity) === 'info' ? 'muted' : findingBadgeVariant(grp.severity)}`}>
                      {inventoryDisplayText('severity', grp.severity, 'vpn_inspector')}
                    </span>
                    <strong title={grp.code}>{grp.code.replaceAll('_', ' ').toLowerCase()}</strong>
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
      </details>

        <div className="fw-vpn-sticky-tabs">
        <TabBar
          className="fw-vpn-drawer-tabs"
          ariaLabel="Tunnel inspection layers"
          activeId={activeTab}
          onChange={(id) => onTabChange(id as DrawerTab)}
          tabs={[
            { id: 'selectors', label: `Phase 1 & 2 (${phase2Rows.length})` },
            { id: 'network', label: `Interface & Routing (${routeRows.length})` },
            { id: 'policies', label: `Firewall Policies (${policyRows.length})` },
            { id: 'relationships', label: 'Relationships' },
          ]}
        />
        </div>

        {activeTab === 'relationships' && (
          <div role="tabpanel" aria-label="VPN relationships" className="fw-vpn-drawer-section">
            <RelationshipViewer key={JSON.stringify([tunnel.vdom, tunnel.scope, tunnel.name, index])} model={vpnRelationships(tunnel, isPanos)} />
          </div>
        )}

        {activeTab === 'selectors' && (
          <div className="fw-vpn-drawer-section" role="tabpanel" aria-label="Phase 1 and 2 Selectors">
            <section className="fw-vpn-drawer-section">
              <h4>{isPanos ? 'IKE and IPsec crypto configuration' : 'Phase 1 — IKE configuration'}</h4>
              {isPanos ? (
                <>
                  <PropertyTable columns="single" items={[
                    { label: "IPSec Crypto Profile", value: <>{cellSummary(phase1.ipsec_crypto_profile)}</> },
                    { label: "ESP Encryption", value: <>{cellSummary(phase1.ipsec_esp_encryption)}</> },
                    { label: "ESP Authentication", value: <>{cellSummary(phase1.ipsec_esp_authentication)}</> },
                    { label: "IPSec DH Group", value: <>{cellSummary(phase1.ipsec_dh_group)}</> }
                  ]} />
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
                <PropertyTable columns="single" items={[
                    { label: "IKE Version", value: <>{cellSummary(phase1.ike_version)}</> },
                    { label: "Remote Gateway", value: <>{cellSummary(phase1.remote_gateway)}</>, mono: true },
                    { label: "Local Interface", value: <>{cellSummary(phase1.interface)}</>, mono: true },
                    { label: "Phase 1 Proposal", value: <>{cellSummary(phase1.proposal)}</> },
                    { label: "Phase 1 DH Groups", value: <>{cellSummary(phase1.dh_groups)}</> },
                    { label: "DPD / NAT-T", value: <>{cellSummary(phase1.dpd)} / {cellSummary(phase1.nattraversal)}</> }
                  ]} />
              )}
            </section>

            <h4>{isPanos ? 'Phase 2 — Proxy IDs' : 'Phase 2 — IPsec selectors'} ({phase2Rows.length})</h4>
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
            <section className="fw-vpn-drawer-section">
              <h4>Interface binding</h4>
              <PropertyTable columns="single" items={[
                    { label: "Tunnel Interface", value: <>{cellSummary(binding.tunnel_interface)}</>, mono: true },
                    { label: "Tunnel IP", value: <>{cellSummary(binding.tunnel_ip)}</>, mono: true },
                    { label: "Zones", value: <>{Array.isArray(binding.zones) && binding.zones.length ? binding.zones.join(', ') : 'None bound'}</> },
                    { label: "Virtual Router / VRF", value: <>{cellSummary(binding.virtual_router)}</> },
                    ...(!isPanos ? [{ label: "Underlying Port", value: <>{cellSummary(binding.underlying_interface)}</> }] : []),
                    ...(!isPanos ? [{ label: "Interface Status", value: <>{cellSummary(binding.interface_status)}</> }] : [])
                  ]} />
            </section>

            <h4>Static routes ({routeRows.length})</h4>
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
