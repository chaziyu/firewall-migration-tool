import { useState, type FormEvent, type MouseEvent } from 'react'
import { DataTable } from '../../components/common/DataTable'
import { ToolRunnerTemplate } from '../../components/templates'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { getDesktopApi } from '../../platform/desktop/bridge'
import { openFileWithDesktopApi } from '../../platform/desktop/files'
import { runConfigDiff } from '../source/sourceApi'
import type { ConfigDiffResponse } from '../source/types'
import { downloadCsvRows } from './presentation/columns'

type ChangeFilter = 'all' | 'added' | 'modified' | 'removed'

function diffRowClass(changeType: string): string {
  if (changeType === 'added') return 'row-success'
  if (changeType === 'modified') return 'row-warn'
  if (changeType === 'removed') return 'row-danger'
  return ''
}

function diffBadgeVariant(changeType: string): 'allow' | 'warn' | 'deny' | 'muted' {
  if (changeType === 'added') return 'allow'
  if (changeType === 'modified') return 'warn'
  if (changeType === 'removed') return 'deny'
  return 'muted'
}

export function ConfigDiffPanel({
  vendor,
  sourceEvidence,
  currentFilename,
}: {
  vendor: string
  sourceEvidence: SourceEvidence
  currentFilename: string
}) {
  const isFortiGate = vendor === 'fortigate'
  const isCiscoAsa = vendor === 'cisco_asa'
  const isJuniper = vendor === 'juniper_srx'
  const acceptExt = isFortiGate || isCiscoAsa ? '.conf,.cfg,.txt' : isJuniper ? '.set,.txt,.conf' : '.xml'
  const [compareFile, setCompareFile] = useState<File | null>(null)
  const [filter, setFilter] = useState<ChangeFilter>('all')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ConfigDiffResponse | null>(null)

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    if (!compareFile) return
    setLoading(true)
    setError(null)
    try {
      const res = await runConfigDiff(vendor, sourceEvidence, compareFile)
      setResult(res)
      setFilter('all')
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Config diff failed')
    } finally {
      setLoading(false)
    }
  }

  function handleCompareFileClick(event: MouseEvent<HTMLInputElement>) {
    if (!getDesktopApi()?.open_file) return
    event.preventDefault()
    void openFileWithDesktopApi(acceptExt)
      .then((file) => {
        if (file) setCompareFile(file)
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : 'Could not open file')
      })
  }

  const inputPanel = (
    <form className="fw-sim-form" aria-label="Firewall-aware structural config diff" onSubmit={(e) => void handleSubmit(e)}>
      <div className="fw-diff-upload">
        <label className="fw-sim-field fw-diff-file-field">
          <span>Comparison Config File ({acceptExt})</span>
          <input
            type="file"
            accept={acceptExt}
            onClick={handleCompareFileClick}
            onChange={(e) => setCompareFile(e.target.files?.[0] ?? null)}
          />
        </label>
        <button type="submit" className="primary-button button-compact" disabled={loading || !compareFile}>
          {loading ? 'Comparing…' : 'Compare Configs'}
        </button>
      </div>
    </form>
  )

  const resultPanel = result ? (
    <>
      {result.warning && <div className="fw-sim-note-warn" role="status">{result.warning}</div>}
      {result.truncated && <div className="fw-sim-note-warn" role="status">Only the first 2,000 change rows are displayed. Summary totals include all compared typed fields.</div>}
      {!result.has_diff ? (
        <div className="fw-sim-note-success" role="status">
          {isJuniper ? 'No typed-model differences found' : 'No structural differences found'} between <strong className="fw-mono">{result.before_name}</strong> and <strong className="fw-mono">{result.after_name}</strong>{isJuniper ? '.' : ' across Policies, NAT, Routes, VPNs, and Interfaces.'}
        </div>
      ) : (
      <div className="fw-sim-result" aria-label="Structural config diff summary">
        <div className="fw-sim-verdict-row">
          <div>
            <div className="fw-sim-verdict-label">
              Diff: <span className="fw-mono">{result.before_name} → {result.after_name}</span>
            </div>
            <div className="fw-sim-verdict-reason">
              Detected {result.summary.total} structural change(s) across {result.domains.length} domain(s).
            </div>
          </div>
          <div className="fw-hero-badges">
            <span className="fw-badge fw-badge-allow">Added: {result.summary.added}</span>
            <span className={`fw-badge fw-badge-${result.summary.modified ? 'warn' : 'muted'}`}>Modified: {result.summary.modified}</span>
            <span className={`fw-badge fw-badge-${result.summary.removed ? 'deny' : 'muted'}`}>Removed: {result.summary.removed}</span>
          </div>
        </div>

        <div className="fw-pm-filter-group" role="group" aria-label="Filter diff changes">
          {([
            ['all', `All (${result.summary.total})`],
            ['added', `Added (${result.summary.added})`],
            ['modified', `Modified (${result.summary.modified})`],
            ['removed', `Removed (${result.summary.removed})`],
          ] as const).map(([key, label]) => (
            <button
              key={key}
              type="button"
              aria-pressed={filter === key}
              className={`fw-pm-filter-btn${filter === key ? ' active' : ''}`}
              onClick={() => setFilter(key)}
            >
              {label}
            </button>
          ))}
        </div>

        {result.domains.map((domain, idx) => {
          const visibleRows = filter === 'all'
            ? domain.rows
            : domain.rows.filter((r) => r.change_type === filter)
          if (!visibleRows.length) return null
          return (
            <details key={domain.name} open className="fw-diff-domain">
              <summary>
                <span>{domain.name} ({visibleRows.length})</span>
                <button
                  type="button"
                  className="secondary-button button-compact"
                  onClick={(e) => {
                    e.preventDefault()
                    downloadCsvRows(
                      ['change', 'item', 'details'],
                      visibleRows as unknown as Record<string, unknown>[],
                      `config_diff_${idx}_${domain.name.toLowerCase().replace(/[^a-z0-9]+/g, '_')}.csv`,
                    )
                  }}
                >
                  ⬇ CSV
                </button>
              </summary>
              <DataTable
                rows={visibleRows}
                columns={[
                  {
                    key: 'change',
                    label: 'Change',
                    widthPx: 88,
                    widthKind: 'short',
                    cellText: (row) => row.change,
                    renderCell: (row) => <span className={`fw-badge fw-badge-${diffBadgeVariant(row.change_type)}`}>{row.change}</span>,
                  },
                  { key: 'item', label: 'Item', widthPx: 180, widthKind: 'identity', mono: true, cellText: (row) => row.item },
                  { key: 'details', label: 'Details', widthPx: 320, cellText: (row) => row.details },
                ]}
                rowKey={(row, rowIdx) => `${row.item}-${rowIdx}`}
                rowHeight={30}
                wrapRows={false}
                rowClassName={(row) => diffRowClass(row.change_type)}
                ariaLabel={`${domain.name} diff`}
                wrapClassName="report-table-wrap"
                tableClassName="report-table fw-table"
              />
            </details>
          )
        })}
      </div>
      )}
    </>
  ) : undefined

  return (
    <ToolRunnerTemplate
      title={isJuniper ? 'Typed Junos Configuration Diff' : 'Firewall-Aware Structural Config Diff'}
      description={
        <>
          {isJuniper
            ? <>Compare typed configuration state from <strong className="fw-mono">{currentFilename}</strong> with a second Junos (.set/.txt/.conf) source. Unmodeled commands are excluded.</>
            : <>Compare active snapshot <strong className="fw-mono">{currentFilename}</strong> against a second {isFortiGate ? 'FortiGate (.conf/.cfg)' : 'PAN-OS (.xml)'} snapshot across Policies, NAT, Routes, VPNs, and Interfaces.</>}
        </>
      }
      inputPanel={inputPanel}
      resultPanel={resultPanel}
      loading={loading}
      loadingLabel="Comparing configurations…"
      error={error}
      hideEmptyResult
    />
  )
}
