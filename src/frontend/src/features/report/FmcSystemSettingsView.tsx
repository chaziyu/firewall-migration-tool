import { useMemo, useState } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { FilterToolbar } from '../../components/templates/FilterToolbar'
import { ToolbarDisclosure } from '../../components/templates/ToolbarDisclosure'
import { resetPreference, updatePreferences } from '../../storage/preferencesStore'
import { useUserPreferences } from '../../storage/useUserPreferences'
import { downloadCsvRows } from './presentation/columns'
import type { ReportRow } from './reportFormatting'
import {
  entityTables,
  maskToPrefix,
  settingsItems,
  settingsTab,
  settingsTabs,
  settingValue,
  type SettingsItem,
  type SettingsTab,
} from './fmcSettingsPresentation'
import './FmcSystemSettingsView.css'

function sourceLabel(item: SettingsItem) {
  if (Array.isArray(item.row._planes) && item.row._planes.length) {
    return (item.row._planes as string[]).join(', ')
  }
  const plane = String(item.row.source_plane ?? '')
  const key = (item.row.presentation as ReportRow | undefined)?.key
  return plane.includes('lina') ? 'LINA' : plane.includes('vms') || key === 'AlertConfig' || key === 'NGFWPolicy' ? 'VMS' : plane || 'Unverified'
}

function SelectedEvidencePanel({ item, onClose }: { item: SettingsItem; onClose: () => void }) {
  const nativeKey = (item.row.presentation as ReportRow | undefined)?.key
  return <div className="fmc-settings-detail" role="region" aria-label={`Details for ${item.label}`}>
    <div className="fmc-settings-detail-head">
      <strong>{item.label}</strong>
      <button type="button" className="secondary-button button-compact" onClick={onClose}>Close</button>
    </div>
    <dl className="fmc-settings-detail-meta">
      <dt>Source</dt><dd>{sourceLabel(item)} ({String(item.row.source_plane ?? 'Unverified')})</dd>
      {Boolean(nativeKey) && <><dt>Native key</dt><dd><code>{String(nativeKey)}</code></dd></>}
      <dt>Status</dt><dd>{String(item.row.status ?? 'Unverified')}</dd>
      {Boolean(item.row.agreement) && <><dt>Reconciliation</dt><dd>{String(item.row.agreement)}</dd></>}
      {item.fields.mask != null && <><dt>Original mask</dt><dd><code>{String(item.fields.mask)}</code></dd></>}
    </dl>
    {item.kind === 'reference' && <pre>{JSON.stringify(item.row.value, null, 2)}</pre>}
    {item.entity === 'access_logging' && <pre>{JSON.stringify(item.fields, null, 2)}</pre>}
    {Array.isArray(item.row.source_refs) && item.row.source_refs.map((ref, index) =>
      <pre key={index}>{JSON.stringify(ref, null, 2)}</pre>)}
  </div>
}

function formatDestination(fields: ReportRow): string | null {
  const host = fields.syslogServer_host ? String(fields.syslogServer_host) : null
  const name = fields.syslogServer_name ? String(fields.syslogServer_name) : null
  const port = fields.syslogServer_port != null ? `:${String(fields.syslogServer_port)}` : ''
  if (host && name) return `${name} (${host}${port})`
  if (host) return `${host}${port}`
  if (fields.syslogServer) return fields.syslogServer_status === 'Ambiguous' ? 'Ambiguous reference' : 'Unresolved reference'
  return null
}

function entityFields(item: SettingsItem): ReportRow {
  if (item.entity === 'access_logging') {
    const usePlatform = item.fields.use_platform_syslog
    return {
      ...item.fields,
      destination: formatDestination(item.fields),
      use_platform_syslog: usePlatform === true ? 'Use platform syslog' : usePlatform === false ? 'Custom' : usePlatform,
    }
  }
  if (item.entity === 'message_override') {
    return {
      ...item.fields,
      agreement: item.row.agreement ?? null,
    }
  }
  return item.fields
}

function entityDisplayValue(entity: string, key: string, value: unknown): string {
  if (key === 'mask' && (entity === 'failover_link' || entity === 'interface_monitor')) return maskToPrefix(value)
  return settingValue(value)
}

function ScalarTable({ items, duration = false, print = false }: { items: SettingsItem[]; duration?: boolean; print?: boolean }) {
  const [sort, setSort] = useState<{ key: string; asc: boolean } | null>(null)
  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  const rows = items.map(item => {
    const rawValue = item.row.value
    const displayValue = settingValue(rawValue, duration ? 'duration' : item.kind)
    const rawStatus = item.row.status !== 'Archived' ? String(item.row.status ?? '') : ''
    const status = rawStatus === 'Unverified' && (rawValue == null || rawValue === '') ? '' : rawStatus
    return {
      setting: item.label,
      value: displayValue,
      qualifier: item.row.qualifier && !['NGFWPolicy', 'device_info', 'AlertConfig'].includes(String(item.row.qualifier))
        ? String(item.row.qualifier) : '',
      status,
      item,
    }
  })
  if (sort) rows.sort((a, b) => settingValue(a[sort.key as keyof typeof a]).localeCompare(
    settingValue(b[sort.key as keyof typeof b]), undefined, { numeric: true }) * (sort.asc ? 1 : -1))
  const columns: DataTableColumn<typeof rows[number]>[] = [
    { key: 'setting', label: 'Setting', widthPx: 220, cellText: row => row.setting },
    { key: 'value', label: duration ? 'Duration' : 'Value', widthPx: 260, cellText: row => row.value,
      renderCell: row => Array.isArray(row.item.row.value) ? <span style={{ whiteSpace: 'pre-line' }}>{row.value}</span> : row.value },
    ...(['qualifier', 'status'] as const).filter(key => rows.some(row => row[key])).map(key => ({
      key, label: key === 'qualifier' ? 'Qualifier' : 'Status', widthPx: 140, cellText: (row: typeof rows[number]) => row[key] || '—',
    })),
  ]
  const selectedItem = !print && selectedKey ? items.find(item => item.key === selectedKey) ?? null : null
  return <>
    <DataTable rows={rows} columns={columns} rowKey={row => row.item.key}
      ariaLabel={duration ? 'Session timeouts' : 'Settings'} resizable={!print}
      flowPageSize={Math.max(50, rows.length)} sortCol={sort?.key} sortAsc={sort?.asc}
      onSort={print ? undefined : key => setSort(old => ({ key, asc: old?.key === key ? !old.asc : true }))}
      onRowClick={print ? undefined : row => setSelectedKey(old => old === row.item.key ? null : row.item.key)} />
    {selectedItem && <SelectedEvidencePanel item={selectedItem} onClose={() => setSelectedKey(null)} />}
  </>
}

function PrintableEntityTable({ entity, items }: { entity: string; items: SettingsItem[] }) {
  const columns: DataTableColumn<SettingsItem>[] = [
    ...entityTables[entity].columns.map(([key, label]) => ({
      key, label, cellText: (item: SettingsItem) => entityDisplayValue(entity, key, entityFields(item)[key]),
    })),
    { key: 'source', label: 'Source', cellText: sourceLabel },
  ]
  return <DataTable rows={items} columns={columns} rowKey={item => item.key}
    ariaLabel={entityTables[entity].title} flowPageSize={Math.max(50, items.length)} />
}

function EntityTable({ entity, items }: { entity: string; items: SettingsItem[] }) {
  const definition = entityTables[entity]
  const [search, setSearch] = useState('')
  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  const preferenceKey = `cisco_ftd:fmc_settings_${entity}`
  const saved = useUserPreferences().report_columns[preferenceKey]
  const [sort, setSort] = useState<{ key: string; asc: boolean } | null>(null)
  const allColumns = [...definition.columns, ['source', 'Source'] as [string, string]]
    .filter(([key], index) => index === 0 || key === 'source' || items.some(item => entityFields(item)[key] != null))
  const defaultHidden = definition.defaultHidden ?? ['source']
  const selectedColumns = saved ?? allColumns.map(([key]) => key).filter(key => !defaultHidden.includes(key))
  const visible = allColumns.filter(([key], index) => index === 0 || selectedColumns.includes(key))
  const rows = items.map(item => ({ ...entityFields(item),
    source: sourceLabel(item), _item: item } as ReportRow))
    .filter(row => !search || allColumns.some(([key]) => entityDisplayValue(entity, key, row[key]).toLowerCase().includes(search.toLowerCase())))
  if (sort) rows.sort((a, b) => entityDisplayValue(entity, sort.key, a[sort.key]).localeCompare(
    entityDisplayValue(entity, sort.key, b[sort.key]), undefined, { numeric: true }) * (sort.asc ? 1 : -1))
  const columns: DataTableColumn<ReportRow>[] = visible.map(([key, label]) => ({
    key, label, sortable: true, widthKind: key === 'host' || key.endsWith('_ip') ? 'identity' : 'content',
    widthPx: key === 'host' || key.endsWith('_ip') ? 155 : key === 'source' ? 95 : 120,
    cellText: row => entityDisplayValue(entity, key, row[key]),
  }))
  const selectedItem = selectedKey ? items.find(item => item.key === selectedKey) ?? null : null
  return <section className="fmc-settings-group">
    <h3>{definition.title}</h3>
    <FilterToolbar
      query={search}
      onQueryChange={setSearch}
      placeholder="Filter rows..."
      actions={<>
        <ToolbarDisclosure label={`Columns (${visible.length})`} align="end">
          {allColumns.map(([key, label], index) => <label key={key}><input type="checkbox" disabled={index === 0}
            checked={index === 0 || selectedColumns.includes(key)} onChange={event => {
              const selected = allColumns.map(([k]) => k).filter(k => k === allColumns[0][0] ||
                (k === key ? event.target.checked : selectedColumns.includes(k)))
              void updatePreferences({ report_columns: { [preferenceKey]: selected } })
            }} />{label}</label>)}
          <button type="button" className="filter-clear" onClick={() => void resetPreference(`report_columns:${preferenceKey}`)}>Reset columns</button>
        </ToolbarDisclosure>
        <button type="button" className="secondary-button button-compact fw-csv-btn" onClick={() =>
          downloadCsvRows(allColumns.map(([key]) => key), rows.map(row => Object.fromEntries(allColumns.map(([key]) => [key, row[key]]))), `fmc-${entity}.csv`,
            key => allColumns.find(([k]) => k === key)?.[1] ?? key)}>CSV</button>
      </>}
    />
    <DataTable rows={rows} columns={columns} rowKey={row => (row._item as SettingsItem).key}
      ariaLabel={definition.title} resizable flowPageSize={Math.max(50, rows.length)}
      sortCol={sort?.key} sortAsc={sort?.asc} onSort={key => setSort(old => ({ key, asc: old?.key === key ? !old.asc : true }))}
      onRowClick={row => {
        const key = (row._item as SettingsItem).key
        setSelectedKey(old => old === key ? null : key)
      }} />
    {selectedItem && <SelectedEvidencePanel item={selectedItem} onClose={() => setSelectedKey(null)} />}
  </section>
}

function SettingsContent({ items, tab }: { items: SettingsItem[]; tab: SettingsTab }) {
  const selected = items.filter(item => settingsTab(item.row.category) === tab)
  const groups = new Map<string, SettingsItem[]>()
  for (const item of selected) {
    const key = item.entity ?? `scalar:${String(item.row.category ?? 'Other Settings')}`
    groups.set(key, [...(groups.get(key) ?? []), item])
  }
  return <>
    {[...groups].sort(([a], [b]) => {
      const order = ['scalar:General', 'scalar:DNS & NTP', 'scalar:Management', 'scalar:ARP', 'scalar:Other Settings',
        'scalar:High Availability', 'failover_link', 'interface_monitor', 'scalar:Logging',
        'syslog_destination', 'access_logging', 'message_override', 'scalar:SNMP', 'snmp_host', 'snmp_station']
      const rank = (key: string) => order.includes(key) ? order.indexOf(key) : order.length
      return rank(a) - rank(b)
    }).map(([key, group]) => {
      if (entityTables[key]) return <EntityTable key={key} entity={key} items={group} />
      const title = key.replace(/^scalar:/, '')
      if (tab === 'Session Timeouts') {
        const timeoutGroups: Record<string, SettingsItem[]> = {}
        for (const item of group) {
          const native = String((item.row.presentation as ReportRow | undefined)?.key ?? '')
          const section = ['conn', 'half-closed', 'udp', 'sctp', 'icmp', 'floating-conn', 'conn-holddown', 'tcp'].includes(native) ? 'Connection'
            : ['xlate', 'pat-xlate'].includes(native) ? 'NAT' : native === 'uauth' ? 'Authentication' : 'Application Protocols'
          ;(timeoutGroups[section] ??= []).push(item)
        }
        return <div key={key}>{['Connection', 'NAT', 'Authentication', 'Application Protocols'].filter(name => timeoutGroups[name]).map(name => {
          const entries = timeoutGroups[name]
          return (
          <section className="fmc-settings-group" key={name}><h3>{name}</h3>
            <ScalarTable items={entries} duration />
          </section>)
        })}</div>
      }
      const labelOrder = title === 'General' ? ['Device model', 'Firmware', 'Firewall mode', 'Snort engine', 'Clustering'] : []
      const ordered = [...group].sort((a, b) => {
        const rank = (label: string) => labelOrder.includes(label) ? labelOrder.indexOf(label) : labelOrder.length
        return rank(a.label) - rank(b.label)
      })
      return <section className="fmc-settings-group" key={key}>
        <h3>{title}</h3>
        <ScalarTable items={ordered} />
      </section>
    })}
    {!selected.length && <p className="report-empty">No displayable archived settings reported.</p>}
  </>
}

function PrintSettings({ items, identity }: { items: SettingsItem[]; identity: string }) {
  return <div className="fmc-settings-print">
    <h2>System & Logs · All configuration</h2><p>{identity} · Device applicability and active state unverified</p>
    {settingsTabs.map(tab => {
      const selected = items.filter(item => settingsTab(item.row.category) === tab)
      if (!selected.length) return null
      const groups = new Map<string, SettingsItem[]>()
      for (const item of selected) {
        const key = item.entity ?? String(item.row.category ?? 'Other Settings')
        groups.set(key, [...(groups.get(key) ?? []), item])
      }
      return <section key={tab}><h2>{tab}</h2>{[...groups].map(([key, group]) => {
        const table = entityTables[key]
        return <section key={key}><h3>{table?.title ?? key}</h3>
          {table ? <PrintableEntityTable entity={key} items={group} /> : <ScalarTable items={group} duration={tab === 'Session Timeouts'} print />}
        </section>
      })}</section>
    })}
  </div>
}

export function FmcSystemSettingsView({ rows, archiveName, tab = 'Settings' }: { rows: ReportRow[]; archiveName?: string; tab?: SettingsTab }) {
  const items = useMemo(() => settingsItems(rows), [rows])
  const context = items.flatMap(item => Array.isArray(item.row.source_refs) ? item.row.source_refs : [])
    .map(ref => ref && typeof ref === 'object' ? String((ref as ReportRow).source_context ?? '') : '')
    .find(value => /revision:([^/]+)/.test(value))
  const revision = context?.match(/revision:([^/]+)/)?.[1]
  const name = archiveName?.split(/[\\/]/).pop() || 'Selected archive'
  const identity = [name, revision && name.toLowerCase() !== `revision ${revision}`.toLowerCase() ? `Revision ${revision}` : null].filter(Boolean).join(' · ')
  return <div className="fmc-settings">
    <div className="fmc-settings-screen">
      <SettingsContent items={items} tab={tab} />
    </div>
    <PrintSettings items={items} identity={identity} />
  </div>
}
