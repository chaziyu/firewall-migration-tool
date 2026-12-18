import { useMemo, useState } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import type { FmcBackupCatalog, FmcBackupRevision } from './fmcBackupApi'

function snapshot(row: FmcBackupRevision) {
  return row.snapshot_epoch_ms ? new Date(row.snapshot_epoch_ms).toLocaleDateString() : 'Unknown'
}

function available(row: FmcBackupRevision) {
  return (row.mapped_objects ?? 0) + (row.mapped_rules ?? 0) + (row.mapped_services ?? 0) > 0 || Boolean(row.recommended_cli)
}

function recommended(rows: FmcBackupRevision[]) {
  const sorted = [...rows].sort((a, b) => (b.snapshot_epoch_ms ?? 0) - (a.snapshot_epoch_ms ?? 0)
    || b.revision.localeCompare(a.revision, undefined, { numeric: true }))
  return sorted.find(row => row.has_deployment && available(row))
    ?? sorted.find(row => row.has_deployment) ?? sorted[0]
}

function label(row: FmcBackupRevision) {
  return row.device_name || row.hostname_candidate || 'Archive ' + row.archive_id
}

function coverage(mapped?: number, source?: number) {
  return source == null || mapped == null ? 'Unknown' : mapped.toLocaleString() + ' / ' + source.toLocaleString()
}

const columns: DataTableColumn<FmcBackupRevision>[] = [
  { key: 'device', label: 'Firewall (candidate)', cellText: label, widthKind: 'identity' },
  { key: 'ip', label: 'Management IP', cellText: row => row.management_ip || 'Unknown', mono: true },
  { key: 'model', label: 'Model', cellText: row => row.model || 'Unknown' },
  { key: 'snapshot', label: 'Snapshot', cellText: snapshot },
  { key: 'objects', label: 'Objects mapped / found', cellText: row => coverage(row.mapped_objects, row.source_objects) },
  { key: 'rules', label: 'Rules mapped / found', cellText: row => coverage(row.mapped_rules, row.source_rules) },
  { key: 'cli', label: 'CLI evidence', cellText: row => row.recommended_cli ? 'Candidate' : row.cli_candidates.length ? 'Review' : 'Unknown' },
]

export function FmcBackupSelection({ catalog, onSelect }: {
  catalog: FmcBackupCatalog
  onSelect: (archiveId: string, revision: string, cliMember?: string) => void
}) {
  const [device, setDevice] = useState('')
  const [revision, setRevision] = useState('')
  const [cliMember, setCliMember] = useState<string | undefined>(undefined)
  const [search, setSearch] = useState('')
  const [advanced, setAdvanced] = useState(false)
  const rows = useMemo(() => {
    const groups = new Map<string, FmcBackupRevision[]>()
    for (const item of catalog.revisions) {
      const items = groups.get(item.archive_id) || []
      items.push(item)
      groups.set(item.archive_id, items)
    }
    return [...groups.values()].map(recommended).sort((a, b) =>
      Number(available(b)) - Number(available(a)) || (b.snapshot_epoch_ms ?? 0) - (a.snapshot_epoch_ms ?? 0))
  }, [catalog])
  const visible = rows.filter(row => [label(row), row.management_ip, row.model, row.archive_id].some(value => value?.toLowerCase().includes(search.toLowerCase())))
  const revisions = catalog.revisions.filter(item => item.archive_id === device)
  const selected = revisions.find(item => item.revision === revision)
  const selectedRow = rows.find(item => item.archive_id === device) ?? null
  function select(row: FmcBackupRevision) {
    setDevice(row.archive_id)
    setRevision(row.revision)
    setCliMember(undefined)
  }
  return (
    <div>
      <p role="status">{catalog.archive_groups} archive groups · {catalog.revisions.length} revisions. Archived identity and deployment state are unverified.</p>
      <label className="field">
        <span>Search firewall</span>
        <input type="search" value={search} onChange={event => setSearch(event.target.value)} placeholder="Hostname, management IP or archive ID" />
      </label>
      <DataTable rows={visible} columns={columns} rowKey={row => row.archive_id}
        selectedRow={selectedRow} onRowClick={select} ariaLabel="FMC archived firewalls"
        emptyMessage="No matching firewall candidates." />
      <p className="fw-landing-desc">Counts are mapped records / native records found, not verified complete configurations. The newest usable archived revision is suggested.</p>
      {selected && (
        <>
          <p><strong>{label(selected)}</strong> · {snapshot(selected)} · Revision {selected.revision}</p>
          <button type="button" className="text-button" aria-expanded={advanced} onClick={() => setAdvanced(!advanced)}>
            {advanced ? 'Hide advanced options' : 'Advanced options'}
          </button>
          {advanced && (
            <div className="ui-form-grid">
              <label className="field">
                <span>Revision</span>
                <select value={revision} onChange={event => { setRevision(event.target.value); setCliMember(undefined) }}>
                  {revisions.map(item => <option key={item.revision} value={item.revision} disabled={!item.has_deployment}>
                    {snapshot(item)} · Revision {item.revision}{!item.has_deployment ? ' (no deployment)' : ''}
                  </option>)}
                </select>
              </label>
              <label className="field">
                <span>CLI evidence (unverified)</span>
                <select value={cliMember === undefined ? 'automatic' : cliMember} onChange={event => setCliMember(event.target.value === 'automatic' ? undefined : event.target.value)}>
                  <option value="automatic">{selected.recommended_cli ? 'Automatic candidate' : 'Automatic (structured only if uncertain)'}</option>
                  <option value="">Structured deployment only</option>
                  {selected.cli_candidates.map(path => <option key={path} value={path}>{path.split('/').slice(-2).join('/')}</option>)}
                </select>
              </label>
            </div>
          )}
          {!available(selected) && <p role="status">Limited mapped configuration. Review another snapshot or the extraction diagnostics.</p>}
        </>
      )}
      <div className="action-row">
        <Button type="button" disabled={!selected?.has_deployment} onClick={() => onSelect(device, revision, cliMember)}>Read configuration</Button>
      </div>
      <small>The local archive is retained for device switching until replacement, reset or 15-minute idle expiry.</small>
    </div>
  )
}
