import { useId, useMemo, useState } from 'react'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { FormGrid } from '../../components/common/FormGrid'
import { Toast } from '../../components/common/Toast'
import { ToolResultHeader } from '../../components/layout/ToolResultHeader'
import { ToolbarDisclosure } from '../../components/templates/ToolbarDisclosure'
import { FilterToolbar, TabBar } from '../../components/templates'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { saveBlobWithFallback } from '../../platform/desktop/files'
import { FileUpload } from '../source/FileUpload'
import { downloadCsvRows } from '../report/presentation/columns'
import { sanitizeLoadedConfig, sanitizeUploadedConfig } from '../source/sourceApi'
import type { SanitizeMode, SanitizeResponse, SourceVendor } from '../source/types'
import { exportFilename, safeDiffLine } from './sanitizerPresentation'
import { useToolChatSnapshot } from '../chat/workspaceChatContext'
import './ConfigurationSanitizerPanel.css'

type OutputTab = 'diff' | 'sanitized' | 'mapping'

type RedactionRow = {
  category: string
  original: string
  replacement: string
}

const MAX_PREVIEW_LINES = 400

function mapColumns(revealOriginals: boolean): DataTableColumn<RedactionRow>[] {
  return [
    { key: 'category', label: 'Category', widthPx: 160, cellText: (row) => row.category },
    { key: 'original', label: 'Original', widthPx: 320, mono: true, cellText: (row) => revealOriginals ? row.original : '[Hidden]' },
    { key: 'replacement', label: 'Replacement', widthPx: 320, mono: true, cellText: (row) => row.replacement },
  ]
}

export function ConfigurationSanitizerPanel({
  vendor,
  sourceEvidence,
  currentFilename,
  onOpenSanitized,
  onBack,
}: {
  vendor?: SourceVendor
  sourceEvidence?: SourceEvidence | null
  currentFilename?: string
  onOpenSanitized?: (file: File) => void
  onBack?: () => void
}) {
  const hasLoaded = Boolean(
    sourceEvidence && (vendor === 'fortigate' || vendor === 'palo_alto' || vendor === 'cisco_asa'),
  )
  const [sourceChoice, setSourceChoice] = useState<'loaded' | 'upload'>(hasLoaded ? 'loaded' : 'upload')
  const [uploadFile, setUploadFile] = useState<File | null>(null)
  const [mode, setMode] = useState<SanitizeMode>('secrets_only')
  const [shiftPrivateIps, setShiftPrivateIps] = useState(false)
  const [maskComments, setMaskComments] = useState(true)
  const [customKeywords, setCustomKeywords] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<SanitizeResponse | null>(null)
  const [activeTab, setActiveTab] = useState<OutputTab>('diff')
  const [downloadStatus, setDownloadStatus] = useState('')

  const controlId = useId()
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('')
  const [revealOriginals, setRevealOriginals] = useState(false)
  const effectiveSourceChoice = hasLoaded ? sourceChoice : 'upload'
  useToolChatSnapshot('sanitize', {
    stage: loading ? 'running' : result ? 'done' : error ? 'failed' : 'setup',
    vendor: result?.vendor ?? null,
    mode: result?.mode ?? mode,
    parser_valid: result?.parser_valid ?? null,
    secrets: result?.counts.secrets ?? null,
    certificates: result?.counts.certificates ?? null,
    public_ips: result?.counts.public_ips ?? null,
    device_domain_ids: result ? result.counts.hostnames + result.counts.domains + result.counts.serials : null,
    comments_keywords: result ? result.counts.comments + result.counts.keywords : null,
    warnings: result?.warnings.length ?? null,
  }, result ?? uploadFile)

  function editSettings() {
    setResult(null)
    setError(null)
    setDownloadStatus('')
    setRevealOriginals(false)
    setQuery('')
    setCategory('')
  }

  async function handleRun() {
    setError(null)
    setDownloadStatus('')
    const options = {
      mode,
      shift_private_ips: mode === 'full_anonymize' ? shiftPrivateIps : false,
      mask_comments: mode === 'full_anonymize' ? maskComments : false,
      custom_keywords: mode === 'full_anonymize' ? customKeywords : '',
    }

    if (effectiveSourceChoice === 'upload' && !uploadFile) {
      setError('Choose a FortiGate (.conf, .txt), Cisco ASA (.cfg, .conf, .txt), or Palo Alto (.xml) configuration file first.')
      return
    }

    setResult(null)
    setRevealOriginals(false)
    setQuery('')
    setCategory('')
    setLoading(true)
    try {
      const res = effectiveSourceChoice === 'loaded' && sourceEvidence && vendor
        ? await sanitizeLoadedConfig(vendor, sourceEvidence, options)
        : await sanitizeUploadedConfig(uploadFile!, options)
      setResult(res)
      setActiveTab('diff')
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Configuration sanitization failed.')
    } finally {
      setLoading(false)
    }
  }

  async function handleDownloadConfig() {
    if (!result) return
    const blob = new Blob([result.sanitized_text], { type: 'text/plain;charset=utf-8' })
    const saved = await saveBlobWithFallback(blob, exportFilename(result))
    if (saved.status === 'saved') {
      setDownloadStatus(`Saved: ${saved.path || saved.filename}`)
    } else if (saved.status === 'downloaded') {
      setDownloadStatus(`Download started: ${saved.filename}`)
    }
  }

  async function handleDownloadMapJson() {
    if (!result || !revealOriginals) return
    const stem = exportFilename(result).replace(/\.[^.]+$/, '')
    const blob = new Blob([JSON.stringify(result.mapping, null, 2)], { type: 'application/json;charset=utf-8' })
    const saved = await saveBlobWithFallback(blob, `${stem}_redaction_map.json`)
    if (saved.status === 'saved') {
      setDownloadStatus(`Saved redaction map: ${saved.path || saved.filename}`)
    } else if (saved.status === 'downloaded') {
      setDownloadStatus(`Download started: ${saved.filename}`)
    }
  }

  function handleOpenInInspector() {
    if (!result || !onOpenSanitized) return
    const file = new File([result.sanitized_text], exportFilename(result), { type: 'text/plain' })
    onOpenSanitized(file)
  }

  const previewText = useMemo(() => {
    if (!result) return ''
    const lines = result.sanitized_text.split(/\r?\n/)
    return lines.slice(0, MAX_PREVIEW_LINES).join('\n')
  }, [result])

  const mapRows = useMemo<RedactionRow[]>(() => {
    if (!result) return []
    const rows: RedactionRow[] = []
    for (const [category, pairs] of Object.entries(result.mapping)) {
      const label = category.replaceAll('_', ' ').replace(/\b\w/g, (c) => c.toUpperCase())
      for (const [original, replacement] of Object.entries(pairs)) {
        rows.push({ category: label, original, replacement })
      }
    }
    return rows
  }, [result])

  const categories = useMemo(() => [...new Set(mapRows.map((row) => row.category))], [mapRows])
  const columns = useMemo(() => mapColumns(revealOriginals), [revealOriginals])
  const filteredRows = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return mapRows.filter((row) => (!category || row.category === category) &&
      (!needle || [row.category, row.replacement, ...(revealOriginals ? [row.original] : [])].some((value) => value.toLowerCase().includes(needle))))
  }, [mapRows, category, query, revealOriginals])
  const visibleDiff = useMemo(() => result?.diff_lines.map(safeDiffLine) ?? [], [result])
  const modeLabel = (value: SanitizeMode) => value === 'full_anonymize' ? 'Full anonymization' : 'Secrets only'
  const vendorLabel = result?.vendor === 'palo_alto' ? 'Palo Alto PAN-OS' : result?.vendor === 'cisco_asa' ? 'Cisco ASA' : result?.vendor === 'fortigate' ? 'FortiGate' : result?.vendor

  const inputPanel = (
    <fieldset className="fw-sanitizer-setup" disabled={loading}>
      <legend className="visually-hidden">Sanitization settings</legend>
      {hasLoaded && (
        <div className="fw-sanitizer-source-toggle" role="radiogroup" aria-label="Configuration source">
          <label className="fw-sanitizer-radio">
            <input
              type="radio"
              name={`${controlId}-source`}
              checked={effectiveSourceChoice === 'loaded'}
              onChange={() => setSourceChoice('loaded')}
            />
            <span>Use loaded configuration ({currentFilename || 'Active config'})</span>
          </label>
          <label className="fw-sanitizer-radio">
            <input
              type="radio"
              name={`${controlId}-source`}
              checked={effectiveSourceChoice === 'upload'}
              onChange={() => setSourceChoice('upload')}
            />
            <span>Upload another configuration</span>
          </label>
        </div>
      )}

      {effectiveSourceChoice === 'upload' && (
        <FileUpload
          accept=".conf,.cfg,.txt,.xml"
          file={uploadFile}
          disabled={loading}
          onChange={setUploadFile}
          title="Drop a configuration file here"
          helpText="Supports FortiGate (.conf, .cfg, .txt), Cisco ASA (.cfg, .conf, .txt), and Palo Alto PAN-OS (.xml) · Processed in memory only"
        />
      )}

      <fieldset className="fw-sanitizer-modes">
        <legend>Sanitization mode</legend>
        {(['secrets_only', 'full_anonymize'] as const).map((value) => (
          <label key={value} className={`fw-sanitizer-mode${mode === value ? ' active' : ''}`}>
            <input type="radio" name={`${controlId}-mode`} checked={mode === value} onChange={() => setMode(value)} />
            <span>
              <strong>{modeLabel(value)}</strong>
              <small>{value === 'secrets_only'
                ? 'Internal troubleshooting · Remove supported credentials; keep network and device identifiers.'
                : 'Preparing to share · Remove supported credentials and anonymize identifiers and public IPs.'}</small>
            </span>
          </label>
        ))}
      </fieldset>

      {mode === 'full_anonymize' && (
        <div className="fw-sanitizer-options">
          <FormGrid>
            <label htmlFor={`${controlId}-keywords`}>
              Customer / site keywords (optional, comma-separated)
              <input id={`${controlId}-keywords`} type="text" placeholder="e.g. Acme, KL-HQ" value={customKeywords} onChange={(e) => setCustomKeywords(e.target.value)} />
            </label>
          </FormGrid>
          <details className="fw-sanitizer-advanced">
            <summary>Advanced options · Private IPs {shiftPrivateIps ? 'mapped' : 'preserved'} · Comments {maskComments ? 'redacted' : 'preserved'}</summary>
            <div className="fw-sanitizer-checks">
              <label className="fw-sanitizer-radio"><input type="checkbox" checked={shiftPrivateIps} onChange={(e) => setShiftPrivateIps(e.target.checked)} /> Anonymize private IPs (RFC 1918)</label>
              <label className="fw-sanitizer-radio"><input type="checkbox" checked={maskComments} onChange={(e) => setMaskComments(e.target.checked)} /> Redact comments and descriptions</label>
            </div>
          </details>
        </div>
      )}

      <div className="fw-sanitizer-actions">
        {effectiveSourceChoice === 'loaded' && (
          <p className="fw-sanitizer-note">
            Loaded configurations already have upload-time secret redaction. Secrets only checks supported export redactions; full anonymization also maps identifiers and IPs.
          </p>
        )}
        <Button
          type="button"
          variant="primary"
          size="compact"
          disabled={loading || (effectiveSourceChoice === 'upload' && !uploadFile)}
          onClick={() => void handleRun()}
        >
          {loading ? 'Sanitizing…' : 'Sanitize Config'}
        </Button>
      </div>
    </fieldset>
  )

  const resultPanel = result ? (
    <div className="fw-sanitizer-results" aria-label="Sanitization results">
      <ToolResultHeader filename={result.filename || 'Loaded configuration'} description={`${vendorLabel} · ${modeLabel(result.mode)}`} onEdit={editSettings} onBack={onBack} />
      <div className="fw-sanitizer-actions fw-sanitizer-result-toolbar">
        <div className={`fw-sanitizer-status ${result.parser_valid && !result.warnings.length ? 'fw-sanitizer-status-ok' : 'fw-sanitizer-status-warn'}`}>
          <ToolbarDisclosure label={result.parser_valid && !result.warnings.length ? 'Validation passed · Review before sharing' : `Review validation${result.warnings.length ? ` (${result.warnings.length} warnings)` : ''}`}>
            <p className="fw-sanitizer-note">Parser structure: {result.parser_valid ? 'verified' : 'not verified'} · {result.warnings.length ? 'Warnings reported' : 'No warnings reported'}</p>
            {!!result.warnings.length && <ul className="fw-sanitizer-warnings">{result.warnings.map((warning, index) => <li key={index}>{warning}</li>)}</ul>}
            <p className="fw-sanitizer-note">Review output before sharing. Automated checks do not guarantee removal of every identifier.</p>
          </ToolbarDisclosure>
        </div>
        <Button type="button" variant="primary" size="compact" onClick={() => void handleDownloadConfig()}>Export Sanitized Config</Button>
        {onOpenSanitized && <Button type="button" variant="secondary" size="compact" onClick={handleOpenInInspector}>Open in Inspector</Button>}
      </div>
      <TabBar
        ariaLabel="Sanitizer output view"
        activeId={activeTab}
        onChange={(id) => { setActiveTab(id as OutputTab); setRevealOriginals(false); setQuery(''); setCategory('') }}
        tabs={[
          { id: 'diff', label: 'Changes', domId: `${controlId}-diff`, ariaControls: `${controlId}-output` },
          { id: 'sanitized', label: 'Sanitized Config', domId: `${controlId}-sanitized`, ariaControls: `${controlId}-output` },
          { id: 'mapping', label: 'Redaction Map', count: mapRows.length, domId: `${controlId}-mapping`, ariaControls: `${controlId}-output` },
        ]}
      />

      <div className="fw-sanitizer-output" id={`${controlId}-output`} role="tabpanel" aria-labelledby={`${controlId}-${activeTab}`}>
        {activeTab === 'diff' ? (
          <>
            <p className="fw-sanitizer-note">Original lines and context are hidden. {result.diff_truncated ? 'Showing a truncated diff; export for the full sanitized configuration.' : 'Only sanitized additions and change locations are shown.'}</p>
            {visibleDiff.length ? (
              <pre className="fw-sanitizer-code" tabIndex={0} aria-label="Sanitized change preview">
                {visibleDiff.map((line, index) => {
                  const cls = line.startsWith('+') && !line.startsWith('+++') ? 'fw-sanitizer-diff-add' : line.startsWith('−') ? 'fw-sanitizer-diff-del' : line.startsWith('@@') ? 'fw-sanitizer-diff-hdr' : ''
                  return <span key={index} className={cls}>{line || ' '}{'\n'}</span>
                })}
              </pre>
            ) : <p className="fw-sanitizer-note">No differences detected.</p>}
          </>
        ) : activeTab === 'sanitized' ? (
          <>
            {result.total_lines > MAX_PREVIEW_LINES && <p className="fw-sanitizer-note">Showing first {MAX_PREVIEW_LINES} of {result.total_lines.toLocaleString()} lines. Export for full output.</p>}
            <pre className="fw-sanitizer-code" tabIndex={0} aria-label="Sanitized configuration preview">{previewText}</pre>
          </>
        ) : mapRows.length === 0 ? (
          <p className="fw-sanitizer-note">No reversible identifier mappings recorded.</p>
        ) : (
          <>
            <div className="fw-sanitizer-map-warning">
              <p className="fw-sanitizer-note">Confidential: this map can reveal original identifiers. Do not include it with a shared sanitized configuration.</p>
              <label className="fw-sanitizer-radio"><input type="checkbox" checked={revealOriginals} onChange={(event) => { setRevealOriginals(event.target.checked); setQuery('') }} /> Show original identifiers and enable confidential exports</label>
            </div>
            <FilterToolbar
              query={query}
              onQueryChange={setQuery}
              placeholder="Search mappings…"
              filters={<select aria-label="Mapping category" value={category} onChange={(event) => setCategory(event.target.value)}><option value="">All categories</option>{categories.map((item) => <option key={item}>{item}</option>)}</select>}
              actions={<>
                <Button type="button" variant="secondary" size="compact" disabled={!revealOriginals} onClick={() => void handleDownloadMapJson()}>Export JSON</Button>
                <Button type="button" variant="secondary" size="compact" disabled={!revealOriginals} onClick={() => {
                  if (!revealOriginals) return
                  const stem = exportFilename(result).replace(/\.[^.]+$/, '')
                  downloadCsvRows(['category', 'original', 'replacement'], mapRows, `${stem}_redaction_map.csv`)
                }}>Export CSV</Button>
              </>}
            />
            <DataTable columns={columns} rows={filteredRows} totalCount={mapRows.length} rowKey={(_, index) => index} resizable resetKey={`${query}:${category}:${revealOriginals}`} ariaLabel="Redaction mappings" wrapClassName="fw-sanitizer-table" emptyMessage="No matching mappings." />
          </>
        )}
      </div>
      <footer className="fw-sanitizer-footer" aria-label="Sanitization summary">
        <span>{vendorLabel} · {modeLabel(result.mode)}</span>
        <span>{result.counts.secrets.toLocaleString()} secrets redacted</span>
        <span>{result.counts.certificates.toLocaleString()} certs / keys</span>
        <span>{result.counts.public_ips.toLocaleString()} public IPs mapped</span>
        <span>{(result.counts.hostnames + result.counts.domains + result.counts.serials).toLocaleString()} device / domain IDs</span>
        <span>{(result.counts.comments + result.counts.keywords).toLocaleString()} comments / keywords</span>
      </footer>
    </div>
  ) : null

  return (
    <section id="sanitize-config-panel" className={`source-configuration fw-landing-panel fw-sanitizer-panel${result ? ' fw-sanitizer-complete' : ''}`} aria-label="Configuration Sanitizer">
      {downloadStatus && <Toast message={downloadStatus} onDismiss={() => setDownloadStatus('')} />}
      {resultPanel || <>
        <div className="fw-sanitizer-actions">
          <p className="fw-sanitizer-note">Remove secrets or anonymize configuration identifiers. FortiGate, Palo Alto PAN-OS and Cisco ASA.</p>
          {onBack && <Button type="button" variant="secondary" size="compact" onClick={onBack}>Back to Read Config</Button>}
        </div>
        {inputPanel}
        {loading && <LoadingState label="Sanitizing…" />}
        {error && <ErrorBanner message={error} />}
      </>}
    </section>
  )
}
