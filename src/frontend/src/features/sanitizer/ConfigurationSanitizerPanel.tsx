import { useId, useMemo, useRef, useState } from 'react'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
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
import { exportFilename, safeDiffLine, SANITIZE_MODES, sanitizeModeLabel, sanitizePresetOptions } from './sanitizerPresentation'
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
  const [sourceChoice, setSourceChoice] = useState<'loaded' | 'upload'>('upload')
  const [uploadFile, setUploadFile] = useState<File | null>(null)
  const [mode, setMode] = useState<SanitizeMode>('secrets_only')
  const [customKeywords, setCustomKeywords] = useState('')
  const [appliedKeywords, setAppliedKeywords] = useState('')
  const running = useRef(false)
  const loadedInput = useRef<{ vendor: SourceVendor; evidence: SourceEvidence } | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<SanitizeResponse | null>(null)
  const [activeTab, setActiveTab] = useState<OutputTab>('diff')
  const [downloadStatus, setDownloadStatus] = useState('')

  const controlId = useId()
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('')
  const [revealOriginals, setRevealOriginals] = useState(false)
  const effectiveSourceChoice = sourceChoice
  const keywordsDirty = mode !== 'secrets_only' && customKeywords !== appliedKeywords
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

  function clearOutput() {
    setResult(null)
    setError(null)
    setDownloadStatus('')
    setRevealOriginals(false)
    setQuery('')
    setCategory('')
    setActiveTab('diff')
  }

  function changeFile() {
    if (running.current) return
    clearOutput()
    setSourceChoice('upload')
    setUploadFile(null)
    loadedInput.current = null
  }

  async function handleRun(nextMode: SanitizeMode, keywords: string, choice: 'loaded' | 'upload', file: File | null) {
    if (running.current || (choice === 'upload' ? !file : !loadedInput.current)) return
    running.current = true
    clearOutput()
    setLoading(true)
    setAppliedKeywords(keywords)
    const options = sanitizePresetOptions(nextMode, keywords)
    try {
      const loaded = loadedInput.current
      const res = choice === 'loaded' && loaded
        ? await sanitizeLoadedConfig(loaded.vendor, loaded.evidence, options)
        : await sanitizeUploadedConfig(file!, options)
      setResult(res)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Configuration sanitization failed.')
    } finally {
      running.current = false
      setLoading(false)
    }
  }

  function handleFileChange(file: File | null) {
    if (running.current) return
    setUploadFile(file)
    setSourceChoice('upload')
    loadedInput.current = null
    if (file) return handleRun(mode, customKeywords, 'upload', file)
    clearOutput()
  }

  function handleLoadedConfig() {
    if (running.current || !sourceEvidence || !vendor || !hasLoaded) return
    loadedInput.current = { vendor, evidence: sourceEvidence }
    setSourceChoice('loaded')
    setUploadFile(null)
    return handleRun(mode, customKeywords, 'loaded', null)
  }

  function handleModeChange(nextMode: SanitizeMode) {
    if (running.current || nextMode === mode) return
    setMode(nextMode)
    return handleRun(nextMode, customKeywords, effectiveSourceChoice, uploadFile)
  }

  function rerun() {
    return handleRun(mode, customKeywords, effectiveSourceChoice, uploadFile)
  }

  async function handleDownloadConfig() {
    if (!result || keywordsDirty) return
    const blob = new Blob([result.sanitized_text], { type: 'text/plain;charset=utf-8' })
    const saved = await saveBlobWithFallback(blob, exportFilename(result))
    if (saved.status === 'saved') {
      setDownloadStatus(`Saved: ${saved.path || saved.filename}`)
    } else if (saved.status === 'downloaded') {
      setDownloadStatus(`Download started: ${saved.filename}`)
    }
  }

  async function handleDownloadMapJson() {
    if (!result || !revealOriginals || keywordsDirty) return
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
    if (!result || !onOpenSanitized || keywordsDirty) return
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
  const vendorLabel = result?.vendor === 'palo_alto' ? 'Palo Alto PAN-OS' : result?.vendor === 'cisco_asa' ? 'Cisco ASA' : result?.vendor === 'fortigate' ? 'FortiGate' : result?.vendor

  const modePanel = (
    <fieldset className="fw-sanitizer-setup" disabled={loading}>
      <legend className="visually-hidden">Sanitization settings</legend>
      <div className="fw-sanitizer-actions">
        <label htmlFor={`${controlId}-mode`} className="fw-sanitizer-mode-label">Sanitization mode</label>
        <select id={`${controlId}-mode`} value={mode} onChange={(event) => handleModeChange(event.target.value as SanitizeMode)}>
          {SANITIZE_MODES.map(({ id, label }) => <option key={id} value={id}>{label}</option>)}
        </select>
        <p className="fw-sanitizer-note fw-sanitizer-coverage">
          {mode === 'secrets_only' ? 'Credentials and keys redacted; names and IPs preserved.' : mode === 'identifiers_only' ? 'Secrets and supported identifiers anonymized; IPs preserved.' : 'Secrets, supported identifiers and IPv4 addresses anonymized.'}
        </p>
      </div>
      {mode !== 'secrets_only' && (
        <div className="fw-sanitizer-actions">
          <label htmlFor={`${controlId}-keywords`} className="fw-sanitizer-mode-label">Additional keywords (optional)</label>
          <input className="fw-sanitizer-keywords" id={`${controlId}-keywords`} type="text" placeholder="Customer name, site name…" value={customKeywords} onChange={(event) => setCustomKeywords(event.target.value)} />
          {result && <Button type="button" variant="secondary" size="compact" disabled={!keywordsDirty} onClick={rerun}>Apply keywords</Button>}
          {result && keywordsDirty && <p className="fw-sanitizer-note" role="status">Apply keywords to update the output before exporting.</p>}
        </div>
      )}
    </fieldset>
  )

  const inputPanel = (
    <>
      {modePanel}
      {effectiveSourceChoice === 'upload' && (
        <FileUpload
          accept=".conf,.cfg,.txt,.xml"
          file={uploadFile}
          disabled={loading}
          onChange={handleFileChange}
          title="Drop a configuration file here"
          helpText="FortiGate (.conf, .cfg, .txt), Cisco ASA (.cfg, .conf, .txt), Palo Alto PAN-OS (.xml) · Sanitization starts automatically"
        />
      )}
      {hasLoaded && effectiveSourceChoice === 'upload' && (
        <div className="fw-sanitizer-actions">
          <Button type="button" variant="secondary" size="compact" disabled={loading} onClick={handleLoadedConfig}>Use loaded configuration ({currentFilename || 'Active config'})</Button>
          <p className="fw-sanitizer-note">Loaded configurations already have upload-time secret redaction.</p>
        </div>
      )}
      {effectiveSourceChoice === 'loaded' && (
        <div className="fw-sanitizer-actions">
          <p className="fw-sanitizer-note">Using loaded configuration: {currentFilename || 'Active config'}</p>
          <Button type="button" variant="secondary" size="compact" disabled={loading} onClick={changeFile}>Change file</Button>
        </div>
      )}
      <p className="fw-sanitizer-note">Processed in memory only. Review the result before sharing.</p>
      {error && <Button type="button" variant="secondary" size="compact" disabled={loading} onClick={rerun}>Retry</Button>}
    </>
  )

  const resultPanel = result ? (
    <div className="fw-sanitizer-results" aria-label="Sanitization results">
      <ToolResultHeader filename={result.filename || 'Loaded configuration'} description={`${vendorLabel} · ${sanitizeModeLabel(result.mode)}`} onEdit={changeFile} editLabel="Change file" onBack={onBack} />
      {modePanel}
      <div className="fw-sanitizer-actions fw-sanitizer-result-toolbar">
        <div className={`fw-sanitizer-status ${result.parser_valid && !result.warnings.length ? 'fw-sanitizer-status-ok' : 'fw-sanitizer-status-warn'}`}>
          <ToolbarDisclosure label={result.parser_valid && !result.warnings.length ? 'Validation passed · Review before sharing' : `Review validation${result.warnings.length ? ` (${result.warnings.length} warnings)` : ''}`}>
            <p className="fw-sanitizer-note">Parser structure: {result.parser_valid ? 'verified' : 'not verified'} · {result.warnings.length ? 'Warnings reported' : 'No warnings reported'}</p>
            {!!result.warnings.length && <ul className="fw-sanitizer-warnings">{result.warnings.map((warning, index) => <li key={index}>{warning}</li>)}</ul>}
            <p className="fw-sanitizer-note">Review output before sharing. Automated checks do not guarantee removal of every identifier.</p>
          </ToolbarDisclosure>
        </div>
        <Button type="button" variant="primary" size="compact" disabled={keywordsDirty} onClick={() => void handleDownloadConfig()}>Export Sanitized Config</Button>
        {onOpenSanitized && <Button type="button" variant="secondary" size="compact" disabled={keywordsDirty} onClick={handleOpenInInspector}>Open in Inspector</Button>}
      </div>
      <TabBar
        ariaLabel="Sanitizer output view"
        activeId={activeTab}
        onChange={(id) => { setActiveTab(id as OutputTab); setRevealOriginals(false); setQuery(''); setCategory('') }}
        tabs={[
          { id: 'diff', label: 'Changes', domId: `${controlId}-diff`, ariaControls: `${controlId}-output` },
          { id: 'sanitized', label: 'Sanitized Config', domId: `${controlId}-sanitized`, ariaControls: `${controlId}-output` },
          ...(mapRows.length ? [{ id: 'mapping', label: 'Redaction Map', count: mapRows.length, domId: `${controlId}-mapping`, ariaControls: `${controlId}-output` }] : []),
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
                <Button type="button" variant="secondary" size="compact" disabled={!revealOriginals || keywordsDirty} onClick={() => void handleDownloadMapJson()}>Export JSON</Button>
                <Button type="button" variant="secondary" size="compact" disabled={!revealOriginals || keywordsDirty} onClick={() => {
                  if (!revealOriginals || keywordsDirty) return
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
        <span>{vendorLabel} · {sanitizeModeLabel(result.mode)}</span>
        <span>{result.counts.secrets.toLocaleString()} secrets redacted</span>
        <span>{result.counts.certificates.toLocaleString()} certs / keys</span>
        {result.mode === 'full_anonymize' && <>
          <span>{result.counts.public_ips.toLocaleString()} public IPv4 mapped</span>
          <span>{result.counts.private_ips.toLocaleString()} private IPv4 mapped</span>
        </>}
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
