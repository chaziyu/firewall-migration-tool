import { useId, useState } from 'react'
import { postJson } from '../../api/client'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { FormGrid } from '../../components/common/FormGrid'
import { useToolChatSnapshot } from '../chat/workspaceChatContext'
import type { CollectionField, SourcePreviewData, SourceVendorOption } from './types'

export type CollectionResult = {
  vendor_id?: string
  preview: SourcePreviewData | null
  collection: { status: string; warnings?: string[]; method?: string; vendor?: string; metadata?: Record<string, unknown> }
  snapshot: import('../../storage/workspaceTypes').SourceEvidence
}

type DiscoveryResult = {
  discovery: {
    management_mode?: string
    fmc_version?: string | null
    domains?: Array<{ uuid?: string; name?: string }>
    selected_domain?: { id?: string; name?: string } | null
    devices?: Array<{ id?: string; name?: string; type?: string; model?: string }>
    warnings?: string[]
  }
}

export function LiveCollection({ vendor, onCollected }: {
  vendor: SourceVendorOption | undefined
  onCollected: (result: CollectionResult) => void
}) {
  const [values, setValues] = useState<Record<string, string | boolean>>({})
  const [busy, setBusy] = useState(false)
  const [status, setStatus] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [snapshot, setSnapshot] = useState<unknown>(null)
  const [managementMode, setManagementMode] = useState<'fmc' | 'fdm'>('fmc')
  const [deployedObjectsOnly, setDeployedObjectsOnly] = useState(true)
  const [discovery, setDiscovery] = useState<DiscoveryResult['discovery'] | null>(null)
  const [scope, setScope] = useState<'domain' | 'device'>('domain')
  const [selectedDeviceId, setSelectedDeviceId] = useState('')

  const modeFmcId = useId()
  const modeFdmId = useId()
  const stateDeployedId = useId()
  const statePendingId = useId()
  const domainSelectId = useId()
  const deviceSelectId = useId()
  const scopeDomainId = useId()
  const scopeDeviceId = useId()

  const [lastOperation, setLastOperation] = useState('none')
  useToolChatSnapshot('collect', {
    vendor: vendor?.vendor_id ?? null,
    stage: busy ? 'running' : error ? 'failed' : status ? 'done' : 'setup',
    operation: lastOperation,
    management_mode: vendor?.vendor_id === 'cisco_ftd' ? managementMode : null,
    discovered_devices: discovery?.devices?.length ?? null,
  }, snapshot)

  const fields = vendor?.live_collection ? vendor.collection?.connection_fields || [] : []
  if (!fields.length) return null
  const isCiscoFtd = vendor?.vendor_id === 'cisco_ftd'
  const isFmc = isCiscoFtd && managementMode === 'fmc'
  const isFdm = isCiscoFtd && managementMode === 'fdm'
  const visibleFields = isFdm ? fields.filter((field) => field.name !== 'domain') : fields

  function buildConnectionPayload() {
    const base = Object.fromEntries(
      visibleFields.map((field) => [field.name, values[field.name] ?? field.default ?? (field.type === 'checkbox' ? false : '')]),
    )
    if (isCiscoFtd) {
      base.management_mode = managementMode
    }
    if (isFmc) {
      base.scope = scope
      if (scope === 'device' && selectedDeviceId) {
        base.device_id = selectedDeviceId
      }
    }
    if (isFdm) {
      base.deployed_objects_only = deployedObjectsOnly
    }
    return base
  }

  async function request(path: string) {
    setLastOperation(path.endsWith('/collect') ? 'collect' : path.endsWith('/discover') ? 'discover' : 'test')
    setBusy(true); setError(null)
    try {
      const result = await postJson<CollectionResult | DiscoveryResult | { status: string }>(path, {
        vendor: vendor?.vendor_id,
        connection: buildConnectionPayload(),
      })
      if (path.endsWith('/collect')) {
        const collected = result as CollectionResult
        if (collected.preview) {
          onCollected(collected)
        }
        setSnapshot(collected.snapshot ?? null)
        if (collected.snapshot) downloadSnapshot(collected.snapshot)
        if (collected.preview) {
          setStatus(`Collected configuration (${collected.collection.status}). ${collected.collection.warnings?.length || 0} warnings.`)
        } else {
          setStatus(`Collected FDM snapshot (${collected.collection.status}). Preview is not yet available for native FDM exports.`)
        }
      } else if (path.endsWith('/discover')) {
        const discovered = (result as DiscoveryResult).discovery
        setDiscovery(discovered)
        if (discovered.selected_domain?.name && !values.domain) {
          setValues((current) => ({ ...current, domain: discovered.selected_domain?.name || '' }))
        }
        const firstDevice = discovered.devices?.[0]?.id || ''
        if (firstDevice && !selectedDeviceId) {
          setSelectedDeviceId(firstDevice)
        }
        const versionText = discovered.fmc_version ? ` (FMC ${discovered.fmc_version})` : ''
        setStatus(`Discovered ${discovered.devices?.length || 0} managed FTD devices${versionText}. Re-enter password to collect.`)
      } else {
        setStatus('Connection successful.')
      }
    } catch (cause) { setError(cause instanceof Error ? cause.message : 'Collection failed') }
    finally {
      setBusy(false)
      setValues((current) => Object.fromEntries(Object.entries(current).map(([key, value]) => [key, /password|token|secret|key/i.test(key) ? '' : value])))
    }
  }

  function downloadSnapshot(content = snapshot) {
    if (!content) return
    const url = URL.createObjectURL(new Blob([JSON.stringify(content, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url
    link.download = `firewall_snapshot_${vendor?.vendor_id || 'source'}_${new Date().toISOString().replace(/[:.]/g, '-')}.json`
    link.click()
    URL.revokeObjectURL(url)
  }

  return <div className="live-collection-fields" aria-label="Live collection">
    <details className="collection-guide"><summary>ⓘ Collection guide</summary><p>Test Connection checks access. Collect retrieves source configuration, prepares a preview, and downloads a reusable JSON snapshot. It does not change the device.</p><p>{vendor?.collection?.method || 'Collection method'} · Credentials are cleared from the form after each request.</p></details>
    {isCiscoFtd && <fieldset className="collection-scope-fieldset">
      <legend>Management mode</legend>
      <div className="collection-radio-group">
        <div className="collection-radio-option">
          <input id={modeFmcId} type="radio" name="ftd_management_mode" value="fmc" checked={managementMode === 'fmc'} onChange={() => { setManagementMode('fmc'); setError(null); setStatus('') }} />
          <label htmlFor={modeFmcId}>FMC — Centralized management</label>
        </div>
        <div className="collection-radio-option">
          <input id={modeFdmId} type="radio" name="ftd_management_mode" value="fdm" checked={managementMode === 'fdm'} onChange={() => { setManagementMode('fdm'); setDiscovery(null); setError(null); setStatus('') }} />
          <label htmlFor={modeFdmId}>FDM — Local management</label>
        </div>
      </div>
    </fieldset>}
    <FormGrid className="collection-grid">{visibleFields.map((field: CollectionField) => <label className="ui-form-field" key={field.name}>
      {field.label}{field.required ? ' *' : ''}
      {field.type === 'checkbox' ? <input type="checkbox" name={field.name} checked={Boolean(values[field.name] ?? field.default)} onChange={(event) => setValues({ ...values, [field.name]: event.target.checked })} />
        : field.options ? <select name={field.name} required={field.required} value={String(values[field.name] ?? field.default ?? '')} onChange={(event) => setValues({ ...values, [field.name]: event.target.value })}>
          <option value="">Select…</option>{field.options.map((option) => <option key={option}>{option}</option>)}
        </select> : <input name={field.name} type={field.type === 'password' ? 'password' : field.type === 'number' ? 'number' : 'text'} required={field.required} autoComplete={field.type === 'password' ? 'new-password' : 'off'} value={String(values[field.name] ?? field.default ?? '')} onChange={(event) => setValues({ ...values, [field.name]: event.target.value })} />}
    </label>)}</FormGrid>
    {isFdm && <div className="collection-discovery-panel">
      <fieldset className="collection-scope-fieldset">
        <legend>Configuration state</legend>
        <div className="collection-radio-group">
          <div className="collection-radio-option">
            <input id={stateDeployedId} type="radio" name="fdm_config_state" value="deployed" checked={deployedObjectsOnly} onChange={() => setDeployedObjectsOnly(true)} />
            <label htmlFor={stateDeployedId}>Deployed configuration (recommended)</label>
          </div>
          <div className="collection-radio-option">
            <input id={statePendingId} type="radio" name="fdm_config_state" value="pending" checked={!deployedObjectsOnly} onChange={() => setDeployedObjectsOnly(false)} />
            <label htmlFor={statePendingId}>Include pending changes</label>
          </div>
        </div>
      </fieldset>
      <p className="collection-export-notice" role="note">
        <strong>Native FULL_EXPORT:</strong> Configuration changes may be temporarily locked during export. The collected ZIP will be sanitized into a reusable JSON snapshot.
      </p>
    </div>}
    {isFmc && discovery && <div className="collection-discovery-panel">
      {discovery.domains && discovery.domains.length > 1 && <div className="ui-form-field">
        <label htmlFor={domainSelectId}>FMC Domain</label>
        <select id={domainSelectId} name="discovered_domain" value={String(values.domain ?? discovery.selected_domain?.name ?? '')} onChange={(event) => setValues({ ...values, domain: event.target.value })}>
          <option value="">Select domain…</option>
          {discovery.domains.map((dom) => <option key={dom.uuid || dom.name} value={dom.name || dom.uuid || ''}>{dom.name || dom.uuid}</option>)}
        </select>
      </div>}
      <fieldset className="collection-scope-fieldset">
        <legend>Collection scope</legend>
        <div className="collection-radio-group">
          <div className="collection-radio-option">
            <input id={scopeDomainId} type="radio" name="fmc_scope" value="domain" checked={scope === 'domain'} onChange={() => setScope('domain')} />
            <label htmlFor={scopeDomainId}>Entire FMC domain</label>
          </div>
          <div className="collection-radio-option">
            <input id={scopeDeviceId} type="radio" name="fmc_scope" value="device" checked={scope === 'device'} onChange={() => setScope('device')} />
            <label htmlFor={scopeDeviceId}>Individual FTD device</label>
          </div>
        </div>
      </fieldset>
      {scope === 'device' && <div className="ui-form-field">
        <label htmlFor={deviceSelectId}>Managed FTD device</label>
        <select id={deviceSelectId} name="fmc_device_id" value={selectedDeviceId} onChange={(event) => setSelectedDeviceId(event.target.value)}>
          <option value="">Select managed FTD device…</option>
          {(discovery.devices || []).map((device) => (
            <option key={device.id} value={device.id || ''}>
              {device.name || device.id}{device.model ? ` (${device.model})` : ''}
            </option>
          ))}
        </select>
      </div>}
    </div>}
    <div className="action-row">
      <Button type="button" variant="secondary" disabled={busy} onClick={() => void request('/api/collection/test')}>Test Connection</Button>
      {isFmc && <Button type="button" variant="secondary" disabled={busy} onClick={() => void request('/api/collection/discover')}>Connect &amp; Discover</Button>}
      <Button type="button" variant="primary" disabled={busy || (isFmc && scope === 'device' && !selectedDeviceId)} onClick={() => void request('/api/collection/collect')}>Collect &amp; Download Snapshot</Button>
    </div>
    {snapshot !== null && <Button type="button" variant="secondary" disabled={busy} onClick={downloadSnapshot}>Download reusable snapshot</Button>}
    {status && <p role="status">{status}</p>}{error && <ErrorBanner message={error} />}
  </div>
}
