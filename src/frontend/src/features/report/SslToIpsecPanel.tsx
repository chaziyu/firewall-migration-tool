import { useEffect, useId, useState } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { SslToIpsecResponse, SslToIpsecPolicyRow, SslToIpsecOverrides } from '../source/types'
import { fetchSslToIpsec } from '../source/sourceApi'
import { saveBlobWithFallback } from '../../platform/desktop/files'
import { downloadCsvRows } from './presentation/columns'
import { interfaceDisabledCell, policyActionTone } from './reportFormatting'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { Toast } from '../../components/common/Toast'
import { PropertyTable } from '../../components/common/PropertyTable'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { CliDraftViewer } from '../../components/common/CliDraftViewer'
import { TabBar } from '../../components/templates/TabBar'
import { groupMigrationWarnings, migrationCliViews } from './presentation/sslToIpsecWorkspace'

export function SslToIpsecPanel({
  vendor,
  sourceEvidence,
  initialData = null,
  onLoaded,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
  initialData?: SslToIpsecResponse | null
  onLoaded?: (vdomKey: string, data: SslToIpsecResponse) => void
}) {
  const id = useId()
  const [activeTab, setActiveTab] = useState('configure')
  const [edits, setEdits] = useState<{ source: SslToIpsecResponse; options: SslToIpsecOverrides } | null>(null)
  const [generation, setGeneration] = useState<{ source: SslToIpsecResponse; options: string; result?: SslToIpsecResponse; error?: string; pending: boolean } | null>(null)
  const [cliView, setCliView] = useState('full')
  const [selectedVdom, setSelectedVdom] = useState<string>('')
  const [state, setState] = useState<{
    vendor: string
    sourceEvidence: SourceEvidence
    vdom: string
    data: SslToIpsecResponse | null
    error: string | null
  } | null>(null)
  const [copied, setCopied] = useState(false)
  const [downloadStatus, setDownloadStatus] = useState('')

  const effectiveInitial =
    initialData && (!selectedVdom || initialData.vdom === selectedVdom)
      ? initialData
      : null
  const matchingState =
    state && state.vendor === vendor && state.sourceEvidence === sourceEvidence && state.vdom === selectedVdom
      ? state
      : null
  const data = effectiveInitial ?? matchingState?.data ?? null
  const loading = !effectiveInitial && !matchingState
  const error = !effectiveInitial ? matchingState?.error ?? null : null

  useEffect(() => {
    if (effectiveInitial) return
    let active = true
    fetchSslToIpsec(vendor, sourceEvidence, selectedVdom || undefined)
      .then((res) => {
        if (!active) return
        setState({ vendor, sourceEvidence, vdom: selectedVdom, data: res, error: null })
        onLoaded?.(res.vdom ?? '', res)
      })
      .catch((err: unknown) => {
        if (!active) return
        setState({
          vendor,
          sourceEvidence,
          vdom: selectedVdom,
          data: null,
          error: err instanceof Error ? err.message : 'SSL-to-IPSec analysis failed',
        })
      })
    return () => { active = false }
  }, [vendor, sourceEvidence, selectedVdom, effectiveInitial, onLoaded])

  const sourcePolicies = data?.source_policies ?? data?.ssl_policies ?? []
  const options: SslToIpsecOverrides = edits && edits.source === data ? edits.options : {}
  const selection: SslToIpsecOverrides = { ...options, policy_ids: options.policy_ids ?? sourcePolicies.map(row => String(row.id)) }
  const signature = JSON.stringify(selection)
  const currentGeneration = generation && generation.source === data && generation.options === signature ? generation : null
  const output = currentGeneration?.result
  const generating = Boolean(generation && generation.source === data && generation.pending)

  function updateOption(patch: SslToIpsecOverrides) {
    if (!data) return
    setEdits({ source: data, options: { ...options, ...patch } })
    setCopied(false)
    setDownloadStatus('')
    setCliView('full')
  }

  async function previewMigration() {
    if (!data || generating || (options.tunnel_name !== undefined && !/^[A-Za-z0-9_-]{1,15}$/.test(options.tunnel_name))) return
    setActiveTab('output')
    if (output) return
    setGeneration({ source: data, options: signature, pending: true })
    setCliView('full')
    try {
      const result = await fetchSslToIpsec(vendor, sourceEvidence, data.vdom ?? undefined, selection)
      if (!result.has_ssl_vpn || result.vdom !== data.vdom || !result.target_settings) throw new Error('Migration draft unavailable or incompatible with this runtime. Refresh and try again.')
      setGeneration({ source: data, options: signature, result, pending: false })
    } catch (err: unknown) {
      setGeneration({ source: data, options: signature, pending: false, error: err instanceof Error ? err.message : 'Migration draft generation failed' })
    }
  }

  async function handleCopyCli() {
    const cli = output?.cli_draft ?? ''
    if (!cli) return
    try {
      await navigator.clipboard.writeText(cli)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setDownloadStatus('Clipboard copy unavailable; use Download CLI instead.')
    }
  }

  async function handleDownloadCli() {
    const cli = output?.cli_draft ?? ''
    if (!cli) return
    const vdomSuffix = data?.vdom ? `_${data.vdom}` : ''
    const blob = new Blob([cli], { type: 'text/plain;charset=utf-8' })
    const outcome = await saveBlobWithFallback(blob, `fortigate${vdomSuffix}_ssl_to_ipsec_draft.txt`)
    if (outcome.status === 'cancelled') setDownloadStatus('CLI draft download cancelled.')
    else if (outcome.status === 'saved') setDownloadStatus(`Saved CLI draft: ${outcome.path || outcome.filename}.`)
    else setDownloadStatus(`Downloaded CLI draft: ${outcome.filename}.`)
  }

  function handleExportPoliciesCsv() {
    const rows = sourcePolicies
    downloadCsvRows(
      ['id', 'name', 'status', 'srcintf', 'dstintf', 'srcaddr', 'dstaddr', 'service', 'action', 'nat', 'schedule', 'groups', 'users', 'profiles'],
      rows as unknown as Record<string, unknown>[],
      'fg_ssl_policies_to_migrate.csv',
      (col) => ({
        id: 'ID',
        name: 'Name',
        status: 'Status',
        srcintf: 'Src Interface',
        dstintf: 'Dst Interface',
        srcaddr: 'Source',
        dstaddr: 'Destination',
        service: 'Service',
        action: 'Action',
        nat: 'NAT',
        schedule: 'Schedule',
        groups: 'Groups',
        users: 'Users',
        profiles: 'Security Profiles',
      }[col] ?? col),
    )
  }

  function handleExportGuiCsv() {
    const rows = output?.gui_rows ?? data?.gui_rows ?? []
    downloadCsvRows(
      ['parameter', 'recommended_value', 'notes'],
      rows as unknown as Record<string, unknown>[],
      'fg_ssl_to_ipsec_gui_params.csv',
      (col) => ({
        parameter: 'Parameter',
        recommended_value: 'Recommended Value',
        notes: 'Notes',
      }[col] ?? col),
    )
  }

  if (loading) {
    return (
      <div className="fw-ssl-ipsec-panel">
        <LoadingState label="Auditing SSL-VPN configuration for Dial-up IPSec migration…" />
      </div>
    )
  }

  if (error && !data) {
    return (
      <div className="fw-ssl-ipsec-panel">
        <ErrorBanner message={error} />
      </div>
    )
  }

  if (!data) return null

  const warnings = data.warnings ?? []
  const infos = data.infos ?? []
  const sslPolicies = sourcePolicies
  const guiRows = output?.gui_rows ?? data.gui_rows ?? []
  const fcRows = output?.forticlient_rows ?? []
  const cutoverRows = output?.cutover_rows ?? []
  const vdoms = data.vdoms ?? []
  const activeVdom = data.vdom ?? 'root'
  const cli = output?.cli_draft ?? ''
  const views = migrationCliViews(cli)
  const view = views.find(item => item.id === cliView) ?? views[0]
  const groups = groupMigrationWarnings(warnings)
  const policyColumns: DataTableColumn<SslToIpsecPolicyRow>[] = [
    { key: 'id', label: 'ID', widthPx: 60, mono: true },
    { key: 'name', label: 'Name', widthPx: 160 },
    { key: 'srcintf', label: 'From', widthPx: 95 },
    { key: 'srcaddr', label: 'Source', widthPx: 150 },
    { key: 'dstintf', label: 'To', widthPx: 95 },
    { key: 'dstaddr', label: 'Destination', widthPx: 150 },
    { key: 'service', label: 'Service', widthPx: 110 },
    { key: 'action', label: 'Action', widthPx: 85, renderCell: row => <span className={policyActionTone(row.action) ? `inventory-tone-${policyActionTone(row.action)}` : undefined}>{row.action}</span> },
    { key: 'status', label: 'Status', widthPx: 85, isMuted: row => interfaceDisabledCell('status', row.status) },
    { key: 'nat', label: 'NAT', widthPx: 75 },
    { key: 'schedule', label: 'Schedule', widthPx: 110 },
    { key: 'groups', label: 'Groups', widthPx: 130 },
    { key: 'users', label: 'Users', widthPx: 130 },
    { key: 'profiles', label: 'Profiles', widthPx: 150 },
  ]
  const tabs = [
    { id: 'configure', label: 'Configure' },
    { id: 'output', label: 'Output' },
  ].map(tab => ({ ...tab, domId: `${id}-${tab.id}`, ariaControls: `${id}-body` }))
  const proposed = data.target_settings ?? {
    tunnel_name: 'RA-IPSec-IKEv2', wan_intf: data.wan_intf ?? '',
    primary_pool: data.primary_pool ?? '', primary_group: data.referenced_groups?.[0] ?? '',
  }
  const candidates = data.migration_options ?? { wan_intf: [], primary_pool: [], primary_group: [] }
  const selectedIds = selection.policy_ids ?? []
  const unresolvedLabels = { wan_intf: 'Incoming interface', primary_pool: 'Tunnel IP pool', primary_group: 'User group', policies: 'Firewall policies' }
  const unresolved = [
    ...(['wan_intf', 'primary_pool', 'primary_group'] as const).filter(key => !(key === 'primary_group' && data.auth_mode === 'cert') && !candidates[key].includes(options[key] || proposed[key])),
    ...(!selectedIds.length ? ['policies' as const] : []),
  ]

  function selectionField(key: 'wan_intf' | 'primary_pool' | 'primary_group', label: string) {
    const value = options[key] ?? ''
    const proposedValue = proposed[key]
    const validProposal = candidates[key].includes(proposedValue)
    return <div className="fw-ssl-ipsec-field">
      <select aria-label={label} value={value} disabled={generating} onChange={event => updateOption({ [key]: event.target.value })}>
        <option value="">{proposedValue ? `${proposedValue} (${validProposal ? 'proposed' : 'unverified proposal'})` : 'Not reported — select object'}</option>
        {candidates[key].map(item => <option key={item} value={item}>{item}</option>)}
      </select>
      {!value && !validProposal && <small className="inventory-tone-warn">Confirmation required; no verified source object selected.</small>}
      {value && <small>Selected from source configuration</small>}
    </div>
  }

  const vdomSelector = vdoms.length > 1 && (
    <label className="fw-ssl-ipsec-vdom-select">
      VDOM
      <select aria-label="Select SSL-VPN VDOM" value={activeVdom} disabled={generating} onChange={event => {
        setActiveTab('configure'); setCliView('full'); setCopied(false); setDownloadStatus(''); setEdits(null); setGeneration(null); setSelectedVdom(event.target.value)
      }}>
        {vdoms.map(vdom => <option key={vdom} value={vdom}>{vdom}</option>)}
      </select>
    </label>
  )

  return (
    <div className="fw-ssl-ipsec-panel">
      <header className="fw-ssl-ipsec-header">
        <div>
          <h3>SSL-to-IPsec Migration</h3>
          <p>{data.model} · FortiOS {data.firmware} · VDOM {activeVdom} · Offline draft</p>
        </div>
        {vdomSelector}
      </header>
      {!data.has_ssl_vpn ? <p role="status">No active SSL-VPN configuration detected in this VDOM.</p> : <>
        <TabBar tabs={tabs} activeId={activeTab} onChange={next => { if (next === 'output') void previewMigration(); else setActiveTab(next) }} compact ariaLabel="SSL-to-IPsec views" />
        <div className="fw-ssl-ipsec-body" id={`${id}-body`} role="tabpanel" aria-labelledby={`${id}-${activeTab}`}>
          {activeTab === 'configure' ? <>
            <section className="fw-ssl-ipsec-section" aria-label="Migration settings">
              <div className="fw-ssl-ipsec-toolbar"><h4>Migration settings</h4><span className="inventory-tone-warn">{unresolved.length ? `${unresolved.length} unresolved settings` : 'Draft requires validation'}</span></div>
              <PropertyTable columns="single" className="fw-ssl-ipsec-form" items={[
                { label: 'Tunnel name', value: <input aria-label="Tunnel name" maxLength={15} value={options.tunnel_name ?? proposed.tunnel_name} disabled={generating} onChange={event => updateOption({ tunnel_name: event.target.value })} /> },
                { label: 'Incoming interface', value: selectionField('wan_intf', 'Incoming interface') },
                { label: 'Authentication', value: <div className="fw-ssl-ipsec-field"><span>{data.auth_label ?? 'Not reported'}</span><small>Derived from source; authentication changes require manual validation.</small></div> },
                ...(data.auth_mode === 'cert' ? [] : [{ label: 'User group', value: selectionField('primary_group', 'User group') }]),
                { label: 'Tunnel IP pool', value: selectionField('primary_pool', 'Tunnel IP pool') },
                { label: 'Firewall policies', value: sslPolicies.length ? `${selectedIds.length} of ${sslPolicies.length} selected — generated disabled` : <span className="inventory-tone-warn">None identified — manual policy review required</span> },
              ]} />
            </section>
            {sslPolicies.length > 0 && <details className="ui-collapsible">
              <summary className="ui-collapsible-summary"><span>Select firewall policies</span><span className="ui-collapsible-meta">{selectedIds.length}/{sslPolicies.length}</span></summary>
              <div className="ui-collapsible-body">
                <p>Only policies detected in this VDOM can be selected. Clones are disabled until manually validated.</p>
                <DataTable layout="flow" rows={sslPolicies} columns={[
                  { key: 'selected', label: 'Include', widthPx: 75, renderCell: row => <input type="checkbox" aria-label={`Include policy ${row.id}`} checked={selectedIds.includes(String(row.id))} disabled={generating} onChange={event => updateOption({ policy_ids: event.target.checked ? [...selectedIds, String(row.id)] : selectedIds.filter(id => id !== String(row.id)) })} /> },
                  ...policyColumns,
                ]} rowKey={(row, index) => `${row.id}:${index}`} resetKey={data} resizable ariaLabel="Existing SSL VPN policies" />
                <button type="button" className="secondary-button button-compact" onClick={handleExportPoliciesCsv}>Source policies CSV</button>
              </div>
            </details>}
            <details className="ui-collapsible">
              <summary className="ui-collapsible-summary"><span>Advanced settings</span></summary>
              <div className="ui-collapsible-body fw-ssl-ipsec-section">
                <p>These are source-derived recommendations. The final values are shown in Output after generation.</p>
                <PropertyTable columns="single" items={(data.gui_rows ?? []).filter(row => !['Tunnel Name', 'Incoming Interface', 'Authentication', 'Mode Config IP Pool'].includes(row.parameter)).map(row => ({ label: row.parameter, value: <div className="fw-ssl-ipsec-field"><span>{row.recommended_value}</span><small>{row.notes}</small></div> }))} />
              </div>
            </details>
            <details className="ui-collapsible">
              <summary className="ui-collapsible-summary"><span>Source configuration &amp; findings</span><span className="ui-collapsible-meta">{warnings.length} findings</span></summary>
              <div className="ui-collapsible-body fw-ssl-ipsec-section">
                <PropertyTable items={[
                  { label: 'Reported SSL listeners', value: data.listen_interfaces?.join(', ') || 'Not reported' },
                  { label: 'SSL VPN portals', value: data.portals_count ?? 'Not reported' },
                  { label: 'Source certificate', value: data.servercert ?? 'Not reported' },
                  { label: 'Referenced groups', value: data.referenced_groups?.join(', ') || 'Not reported' },
                ]} />
                {groups.map(group => <div key={group.title}><strong>{group.title}</strong><ul className="fw-ssl-ipsec-notes">{group.items.map(item => <li key={item}>{item}</li>)}</ul></div>)}
                {infos.length > 0 && <div><strong>Migration notes</strong><ul className="fw-ssl-ipsec-notes">{infos.map((info, index) => <li key={index}>{info}</li>)}</ul></div>}
              </div>
            </details>
            <div className="fw-ssl-ipsec-toolbar">
              <p>{unresolved.length ? 'Incomplete draft allowed for review only.' : 'Review generated configuration before deployment.'}</p>
              <button type="button" className="primary-button button-compact" disabled={generating || !/^[A-Za-z0-9_-]{1,15}$/.test(options.tunnel_name ?? proposed.tunnel_name)} onClick={() => void previewMigration()}>Preview migration</button>
            </div>
          </> : <>
            {generating && <LoadingState label="Generating migration draft…" />}
            {currentGeneration?.error && <ErrorBanner message={currentGeneration.error} />}
            {!generating && !output && <button type="button" className="secondary-button button-compact" onClick={() => setActiveTab('configure')}>Back to configuration</button>}
            {output && <>
              <div className="fw-ssl-ipsec-toolbar"><h4>Migration output</h4><button type="button" className="secondary-button button-compact" onClick={() => setActiveTab('configure')}>Edit settings</button></div>
              <p className="inventory-tone-warn">Offline draft — manual firmware, authentication, policy and deployment validation required. Cloned policies are disabled.</p>
              {output.unresolved_settings?.length ? <p>Unresolved: {output.unresolved_settings.map(key => unresolvedLabels[key as keyof typeof unresolvedLabels] ?? key).join(', ')}</p> : null}
              <div className="fw-ssl-ipsec-toolbar">
                <h4>FortiGate CLI draft</h4>
                <div className="fw-ssl-ipsec-cli-actions">
                  <button type="button" className="secondary-button button-compact" disabled={!cli} onClick={() => void handleCopyCli()}>{copied ? 'Copied' : 'Copy full CLI'}</button>
                  <button type="button" className="primary-button button-compact" disabled={!cli} onClick={() => void handleDownloadCli()}>Download .txt</button>
                </div>
              </div>
              <p>Partial views are previews only. Copy and download use the complete generated draft.</p>
              {downloadStatus && <Toast message={downloadStatus} onDismiss={() => setDownloadStatus('')} />}
              {cli && <>
                <TabBar compact selectionMode="filter" tabs={views} activeId={view.id} onChange={setCliView} ariaLabel="CLI sections" />
                <CliDraftViewer key={`${signature}:${view.id}`} text={view.text} startLine={view.startLine} label={view.label + ' preview'} />
              </>}
              <details className="ui-collapsible">
                <summary className="ui-collapsible-summary"><span>FortiGate parameters</span></summary>
                <div className="ui-collapsible-body fw-ssl-ipsec-section">
                  <PropertyTable columns="single" items={guiRows.map(row => ({ label: row.parameter, value: <div className="fw-ssl-ipsec-field"><span>{row.recommended_value}</span><small>{row.notes}</small></div> }))} />
                  <button type="button" className="secondary-button button-compact" onClick={handleExportGuiCsv} disabled={!guiRows.length}>Parameters CSV</button>
                </div>
              </details>
              <details className="ui-collapsible">
                <summary className="ui-collapsible-summary"><span>FortiClient settings</span></summary>
                <div className="ui-collapsible-body"><PropertyTable items={fcRows.map((row, index) => ({ key: String(index), label: row.setting, value: row.value }))} /></div>
              </details>
              <details className="ui-collapsible">
                <summary className="ui-collapsible-summary"><span>Cutover checklist</span></summary>
                <div className="ui-collapsible-body fw-ssl-ipsec-section"><ol className="fw-ssl-ipsec-notes">{cutoverRows.map((row, index) => <li key={index}><strong>{row.phase}</strong> — {row.action}</li>)}</ol>
                  <p>Rollback: retain the existing SSL VPN configuration and restore the previous client profile and policy path if pilot validation fails.</p></div>
              </details>
            </>}
          </>}
        </div>
      </>}
    </div>
  )
}
