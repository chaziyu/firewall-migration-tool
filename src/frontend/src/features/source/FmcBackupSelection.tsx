import { useMemo, useRef } from 'react'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import type { FmcBackupCatalog, FmcBackupRevision } from './fmcBackupApi'
import { archivedHaGroups, available, recommended } from './fmcBackupCatalog'

export type FmcSelectionState = {
  backupId: string
  device: string
  revision: string
  cliMember?: string
  search: string
  advanced: boolean
  filters: boolean
  showObjects: boolean
  showRules: boolean
  showCli: boolean
  deploymentFilter: 'all' | 'available' | 'unavailable'
}

function snapshot(row: FmcBackupRevision) {
  return row.snapshot_epoch_ms ? new Date(row.snapshot_epoch_ms).toLocaleDateString() : 'Unknown'
}

function label(row: FmcBackupRevision) {
  return row.device_name || row.hostname_candidate || 'Archive ' + row.archive_id
}

function coverage(mapped?: number, source?: number) {
  return source == null ? 'Unknown' : (mapped == null ? 'Not mapped' : mapped.toLocaleString()) + ' / ' + source.toLocaleString()
}

function status(row: FmcBackupRevision) {
  if (!row.has_deployment) return 'No deployment'
  if (row.profile_status !== 'PROFILED') return 'Unprofiled'
  if (row.profile_scope === 'METADATA_ONLY') return available(row) ? 'Candidate' : 'Limited'
  return available(row) ? 'Partial' : 'Limited'
}

function model(row: FmcBackupRevision) {
  const firepower = row.model?.match(/\bFirepower\s+(\d{4})\b/i)
  return firepower ? 'Firepower ' + firepower[1] : row.model?.replace(/^Cisco\s+/i, '') || 'Unknown'
}

const baseColumns: DataTableColumn<FmcBackupRevision>[] = [
  { key: 'device', label: 'Firewall', cellText: label, widthKind: 'identity', singleLine: true },
  { key: 'ip', label: 'Management IP', cellText: row => row.management_ip || 'Unknown', mono: true, singleLine: true },
  { key: 'model', label: 'Model', cellText: model, cellTitle: row => row.model || 'Unknown', singleLine: true },
  { key: 'snapshot', label: 'Snapshot', cellText: snapshot, singleLine: true },
]
const evidenceColumns: DataTableColumn<FmcBackupRevision>[] = [
  { key: 'objects', label: 'Objects mapped / found', cellText: row => coverage(row.mapped_objects, row.source_objects) },
  { key: 'rules', label: 'Rules mapped / found', cellText: row => coverage(row.mapped_rules, row.source_rules) },
  { key: 'cli', label: 'CLI evidence', cellText: row => row.recommended_cli ? 'Candidate' : row.cli_candidates.length ? 'Review' : 'Unknown' },
]

export function FmcBackupSelection({ catalog, selection, onChange, onSelect, loading }: {
  catalog: FmcBackupCatalog
  selection: FmcSelectionState | null
  onChange: (state: FmcSelectionState) => void
  onSelect: (archiveId: string, revision: string, cliMember?: string) => Promise<void>
  loading: boolean
}) {
  const state: FmcSelectionState = selection?.backupId === catalog.backup_id ? selection : {
    backupId: catalog.backup_id, device: '', revision: '', search: '', advanced: false, filters: false,
    showObjects: false, showRules: false, showCli: false, deploymentFilter: 'all',
  }
  const reading = useRef(false)
  const update = (changes: Partial<FmcSelectionState>) => onChange({ ...state, ...changes })
  const rows = useMemo(() => {
    const groups = new Map<string, FmcBackupRevision[]>()
    for (const item of catalog.revisions) {
      const items = groups.get(item.archive_id) || []
      items.push(item)
      groups.set(item.archive_id, items)
    }
    return [...groups.values()].map(recommended).sort((a, b) =>
      Number(b.has_deployment && available(b)) - Number(a.has_deployment && available(a))
      || (b.snapshot_epoch_ms ?? 0) - (a.snapshot_epoch_ms ?? 0))
  }, [catalog])
  const ha = useMemo(() => archivedHaGroups(rows), [rows])
  const ordered = useMemo(() => {
    const membership = new Map<string, FmcBackupRevision[]>()
    for (const members of ha.values()) for (const member of members) membership.set(member.archive_id, members)
    const seen = new Set<string>()
    const result: FmcBackupRevision[] = []
    for (const row of rows) {
      for (const member of membership.get(row.archive_id) ?? [row]) {
        if (!seen.has(member.archive_id)) { seen.add(member.archive_id); result.push(member) }
      }
    }
    return result
  }, [rows, ha])
  const visible = useMemo(() => ordered.filter(row => {
    const query = state.search.trim().toLowerCase()
    return [label(row), row.management_ip, row.model, row.archive_id].some(value => value?.toLowerCase().includes(query))
      && (state.deploymentFilter === 'all' || row.has_deployment === (state.deploymentFilter === 'available'))
  }), [ordered, state.search, state.deploymentFilter])
  const columns: DataTableColumn<FmcBackupRevision>[] = [
    ...baseColumns,
    { key: 'status', label: 'Status', singleLine: true, cellText: row => {
      for (const [primary, members] of ha) {
        if (members.some(member => member.archive_id === row.archive_id))
          return (row.device_uuid_candidate === primary ? 'HA primary' : 'HA secondary') + ' · ' + status(row)
      }
      return status(row)
    } },
    ...evidenceColumns.filter(col => col.key === 'objects' ? state.showObjects : col.key === 'rules' ? state.showRules : state.showCli),
  ]
  const revisions = catalog.revisions.filter(item => item.archive_id === state.device)
  const selected = revisions.find(item => item.revision === state.revision)
  const selectedRow = rows.find(item => item.archive_id === state.device) ?? null
  function select(row: FmcBackupRevision) {
    if (state.device !== row.archive_id) update({ device: row.archive_id, revision: row.revision, cliMember: undefined })
  }
  async function read(row?: FmcBackupRevision) {
    const target = row && row.archive_id !== state.device ? row : selected
    if (!target?.has_deployment || loading || reading.current) return
    reading.current = true
    try {
      await onSelect(target.archive_id, target.revision, target === selected ? state.cliMember : undefined)
    } finally { reading.current = false }
  }
  return (
    <div className="fmc-selection">
      <div className="fmc-selection-heading"><h2>Select firewall</h2><span>Archived configuration</span></div>
      <div className="fmc-selection-toolbar">
        <input type="search" aria-label="Search firewall" placeholder="Search firewall..." value={state.search}
          onChange={event => update({ search: event.target.value })} />
        <Button type="button" variant="secondary" aria-expanded={state.filters} onClick={() => update({ filters: !state.filters })}>Filters</Button>
      </div>
      {state.filters && <div className="fmc-selection-options">
        <label>Deployment <select value={state.deploymentFilter} onChange={event => update({ deploymentFilter: event.target.value as FmcSelectionState['deploymentFilter'] })}>
          <option value="all">All</option><option value="available">Available</option><option value="unavailable">Unavailable</option>
        </select></label>
        <label><input type="checkbox" checked={state.showObjects} onChange={event => update({ showObjects: event.target.checked })} /> Objects mapped / found</label>
        <label><input type="checkbox" checked={state.showRules} onChange={event => update({ showRules: event.target.checked })} /> Rules mapped / found</label>
        <label><input type="checkbox" checked={state.showCli} onChange={event => update({ showCli: event.target.checked })} /> CLI evidence</label>
      </div>}
      {state.advanced && selected && <div className="fmc-selection-options">
        <label>Revision <select value={state.revision} onChange={event => update({ revision: event.target.value, cliMember: undefined })}>
          {revisions.map(item => <option key={item.revision} value={item.revision} disabled={!item.has_deployment}>
            {snapshot(item)} · Revision {item.revision}{!item.has_deployment ? ' (no deployment)' : ''}
          </option>)}
        </select></label>
        <label>CLI evidence <select value={state.cliMember === undefined ? 'automatic' : state.cliMember}
          onChange={event => update({ cliMember: event.target.value === 'automatic' ? undefined : event.target.value })}>
          <option value="automatic">Automatic candidate</option><option value="">Structured deployment only</option>
          {selected.cli_candidates.map(path => <option key={path} value={path}>{path.split('/').slice(-2).join('/')}</option>)}
        </select></label>
      </div>}
      <DataTable layout="fill" rows={visible} columns={columns} rowKey={row => row.archive_id} resizable
        selectedRow={selectedRow} onRowClick={select} onRowDoubleClick={row => { select(row); void read(row) }}
        wrapClassName="fmc-selection-table" ariaLabel="FMC archived firewalls" emptyMessage="No matching firewall candidates." />
      <div className="fmc-selection-footer">
        <div><span className="fmc-selection-count" role="status">{selected ? label(selected) + ' · Revision ' + selected.revision : visible.length + ' of ' + catalog.archive_groups + ' archive groups'}</span>
          <button type="button" className="text-button" aria-expanded={state.advanced} disabled={!selected}
            onClick={() => update({ advanced: !state.advanced })}>Advanced options</button></div>
        <Button type="button" disabled={!selected?.has_deployment || loading} onClick={() => void read()}>
          {loading ? 'Reading…' : 'Read Config'}
        </Button>
      </div>
      <small className="fmc-selection-note">Archived identities and deployment state are unverified. HA roles reflect matching archived evidence only.</small>
    </div>
  )
}
