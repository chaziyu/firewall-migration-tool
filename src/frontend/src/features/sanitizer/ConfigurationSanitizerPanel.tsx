import { useMemo, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import { tabKeyboard } from '../../components/common/tabKeyboard'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { saveBlobWithFallback } from '../../platform/desktop/files'
import { FileUpload } from '../source/FileUpload'
import { downloadCsvRows } from '../report/presentation/columns'
import { sanitizeLoadedConfig, sanitizeUploadedConfig } from '../source/sourceApi'
import type { SanitizeMode, SanitizeResponse, SourceVendor } from '../source/types'
import './ConfigurationSanitizerPanel.css'

type OutputTab = 'diff' | 'sanitized' | 'mapping'

type RedactionRow = {
  category: string
  original: string
  replacement: string
}

const MAX_PREVIEW_LINES = 400

const MAP_COLUMNS: DataTableColumn<RedactionRow>[] = [
  { key: 'category', label: 'Category', sortable: true, cellText: (row) => row.category },
  { key: 'original', label: 'Original', mono: true, sortable: true, cellText: (row) => row.original },
  { key: 'replacement', label: 'Replacement', mono: true, sortable: true, cellText: (row) => row.replacement },
]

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

  const effectiveSourceChoice = hasLoaded ? sourceChoice : 'upload'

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
    const saved = await saveBlobWithFallback(blob, result.output_filename)
    if (saved.status === 'saved') {
      setDownloadStatus(`Saved: ${saved.path || saved.filename}`)
    } else if (saved.status === 'downloaded') {
      setDownloadStatus(`Download started: ${saved.filename}`)
    }
  }

  async function handleDownloadMapJson() {
    if (!result) return
    const stem = result.output_filename.replace(/\.[^.]+$/, '')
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
    const file = new File([result.sanitized_text], result.output_filename, { type: 'text/plain' })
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

  return (
    <section id="sanitize-config-panel" className="source-configuration fw-landing-panel fw-sanitizer-panel" aria-label="Configuration Sanitizer">
      <div className="fw-sanitizer-head">
        <div className="fw-landing-header">
          <div className="fw-landing-eyebrow">Mode 4 · Sanitize Config</div>
          <h2 className="fw-landing-title">Sanitize firewall configurations</h2>
          <p className="fw-landing-desc">
            In-memory Mode 1 (Secrets Only) or Mode 2 (Full Anonymization) export for FortiGate (.conf / .cfg / .txt) and Palo Alto (.xml).
          </p>
        </div>
        {onBack && (
          <Button type="button" variant="secondary" className="button-compact" onClick={onBack}>
            ← Back to upload
          </Button>
        )}
      </div>

      {hasLoaded && (
        <div className="fw-sanitizer-source-toggle" role="radiogroup" aria-label="Configuration source">
          <label className="fw-sanitizer-radio">
            <input
              type="radio"
              name="sanitizer-source"
              checked={effectiveSourceChoice === 'loaded'}
              onChange={() => setSourceChoice('loaded')}
            />
            <span>Use loaded configuration ({currentFilename || 'Active config'})</span>
          </label>
          <label className="fw-sanitizer-radio">
            <input
              type="radio"
              name="sanitizer-source"
              checked={effectiveSourceChoice === 'upload'}
              onChange={() => setSourceChoice('upload')}
            />
            <span>Upload another raw file (.conf, .txt, .xml)</span>
          </label>
        </div>
      )}

      {effectiveSourceChoice === 'upload' && (
        <FileUpload
          accept=".conf,.cfg,.txt,.xml"
          file={uploadFile}
          onChange={setUploadFile}
          title="Drop a configuration file here"
          helpText="Supports FortiGate (.conf, .cfg, .txt), Cisco ASA (.cfg, .conf, .txt), and Palo Alto PAN-OS (.xml) · Processed in memory only"
        />
      )}

      <div className="fw-sanitizer-modes" role="radiogroup" aria-label="Sanitization mode">
        <button
          type="button"
          role="radio"
          aria-checked={mode === 'secrets_only'}
          className={`fw-sanitizer-mode-card${mode === 'secrets_only' ? ' active' : ''}`}
          onClick={() => setMode('secrets_only')}
        >
          <strong>Mode 1 · Secrets Only (Internal Troubleshooting)</strong>
          <span>Scrubs passwords, hashes, VPN PSKs, private keys, certificates, SNMP communities, and API keys while keeping real IPs, hostnames, and rules.</span>
        </button>
        <button
          type="button"
          role="radio"
          aria-checked={mode === 'full_anonymize'}
          className={`fw-sanitizer-mode-card${mode === 'full_anonymize' ? ' active' : ''}`}
          onClick={() => setMode('full_anonymize')}
        >
          <strong>Mode 2 · Full Anonymization (Project &amp; Sharing)</strong>
          <span>Scrubs all secrets plus hostnames, serials, FQDNs/emails, custom usernames, comments, keywords, and deterministically maps public IPs preserving subnets.</span>
        </button>
      </div>

      {mode === 'full_anonymize' && (
        <div className="fw-sanitizer-options">
          <div className="fw-sanitizer-checks">
            <label className="fw-sanitizer-check">
              <input
                type="checkbox"
                checked={shiftPrivateIps}
                onChange={(e) => setShiftPrivateIps(e.target.checked)}
              />
              <span>Also shift private RFC 1918 IPs (10.x / 172.16–31.x / 192.168.x)</span>
            </label>
            <label className="fw-sanitizer-check">
              <input
                type="checkbox"
                checked={maskComments}
                onChange={(e) => setMaskComments(e.target.checked)}
              />
              <span>Redact comments &amp; descriptions</span>
            </label>
          </div>
          <div className="fw-sanitizer-keywords">
            <label htmlFor="fw-sanitizer-kw">Custom customer / site keywords (comma-separated)</label>
            <input
              id="fw-sanitizer-kw"
              type="text"
              placeholder="e.g. Acme, Contoso, KL-HQ"
              value={customKeywords}
              onChange={(e) => setCustomKeywords(e.target.value)}
            />
          </div>
        </div>
      )}

      <div className="fw-sanitizer-actions">
        <Button
          type="button"
          variant="primary"
          disabled={loading || (effectiveSourceChoice === 'upload' && !uploadFile)}
          onClick={() => void handleRun()}
        >
          {loading ? 'Sanitizing…' : 'Sanitize Configuration'}
        </Button>
        {effectiveSourceChoice === 'loaded' && (
          <p className="fw-sanitizer-note">
            Loaded configurations already have upload-time secret redaction applied; Mode 1 ensures PEM/SNMP export parity and Mode 2 anonymizes identifiers and IPs.
          </p>
        )}
      </div>

      {error && <ErrorBanner message={error} />}
      {downloadStatus && <Toast message={downloadStatus} onDismiss={() => setDownloadStatus('')} />}

      {result && (
        <section className="fw-card" aria-label="Sanitization results">
          <AlertBox
            tone={result.parser_valid && result.warnings.length === 0 ? 'success' : 'warn'}
            title={
              result.parser_valid && result.warnings.length === 0
                ? `Sanitization Complete — ${result.vendor === 'palo_alto' ? 'Palo Alto PAN-OS' : 'FortiGate'} (${result.mode === 'full_anonymize' ? 'Mode 2 · Full Anonymization' : 'Mode 1 · Secrets Only'})`
                : 'Sanitization Complete with Warnings'
            }
          >
            <p style={{ margin: '4px 0 0' }}>
              {result.warnings.length > 0
                ? result.warnings.join(' ')
                : 'Post-sanitization leak scan clean and parser structure verified.'}
            </p>
          </AlertBox>

          <div className="fw-sanitizer-metrics" style={{ marginTop: 12 }}>
            <div className="fw-sanitizer-metric">
              <span className="fw-sanitizer-metric-label">Secrets Redacted</span>
              <span className="fw-sanitizer-metric-value">{result.counts.secrets.toLocaleString()}</span>
            </div>
            <div className="fw-sanitizer-metric">
              <span className="fw-sanitizer-metric-label">Certs / Keys</span>
              <span className="fw-sanitizer-metric-value">{result.counts.certificates.toLocaleString()}</span>
            </div>
            <div className="fw-sanitizer-metric">
              <span className="fw-sanitizer-metric-label">Public IPs Mapped</span>
              <span className="fw-sanitizer-metric-value">{result.counts.public_ips.toLocaleString()}</span>
            </div>
            <div className="fw-sanitizer-metric">
              <span className="fw-sanitizer-metric-label">Hostnames / Domains</span>
              <span className="fw-sanitizer-metric-value">
                {(result.counts.hostnames + result.counts.domains + result.counts.serials).toLocaleString()}
              </span>
            </div>
            <div className="fw-sanitizer-metric">
              <span className="fw-sanitizer-metric-label">Comments / Keywords</span>
              <span className="fw-sanitizer-metric-value">
                {(result.counts.comments + result.counts.keywords).toLocaleString()}
              </span>
            </div>
          </div>

          <div className="fw-sanitizer-actions" style={{ marginTop: 12 }}>
            <Button type="button" variant="primary" onClick={() => void handleDownloadConfig()}>
              Export Sanitized Config
            </Button>
            {mapRows.length > 0 && (
              <Button type="button" variant="secondary" onClick={() => void handleDownloadMapJson()}>
                Download Redaction Map
              </Button>
            )}
            {onOpenSanitized && (
              <Button type="button" variant="secondary" onClick={handleOpenInInspector}>
                Open in Inspector
              </Button>
            )}
          </div>

          <nav className="report-object-tabs fw-tablist" style={{ marginTop: 14 }} role="tablist" aria-label="Sanitizer output view" onKeyDown={tabKeyboard}>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'diff'}
              className={`fw-tab-btn${activeTab === 'diff' ? ' active' : ''}`}
              onClick={() => setActiveTab('diff')}
            >
              Diff Preview
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'sanitized'}
              className={`fw-tab-btn${activeTab === 'sanitized' ? ' active' : ''}`}
              onClick={() => setActiveTab('sanitized')}
            >
              Sanitized Preview
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'mapping'}
              className={`fw-tab-btn${activeTab === 'mapping' ? ' active' : ''}`}
              onClick={() => setActiveTab('mapping')}
            >
              Redaction Map ({mapRows.length.toLocaleString()})
            </button>
          </nav>

          <div style={{ marginTop: 10 }}>
            {activeTab === 'diff' ? (
              result.diff_lines.length === 0 ? (
                <p className="fw-sanitizer-note">No differences detected (no matching items to redact).</p>
              ) : (
                <>
                  {result.diff_truncated && (
                    <p className="fw-sanitizer-note" style={{ marginBottom: 6 }}>
                      Showing truncated unified diff. Export the sanitized file for full output.
                    </p>
                  )}
                  <pre className="fw-sanitizer-code">
                    {result.diff_lines.map((line, idx) => {
                      const cls = line.startsWith('+') && !line.startsWith('+++')
                        ? 'fw-sanitizer-diff-add'
                        : line.startsWith('-') && !line.startsWith('---')
                          ? 'fw-sanitizer-diff-del'
                          : line.startsWith('@@')
                            ? 'fw-sanitizer-diff-hdr'
                            : ''
                      return <div key={idx} className={cls}>{line || ' '}</div>
                    })}
                  </pre>
                </>
              )
            ) : activeTab === 'sanitized' ? (
              <>
                {result.total_lines > MAX_PREVIEW_LINES && (
                  <p className="fw-sanitizer-note" style={{ marginBottom: 6 }}>
                    Showing first {MAX_PREVIEW_LINES} of {result.total_lines.toLocaleString()} lines.
                  </p>
                )}
                <pre className="fw-sanitizer-code">{previewText}</pre>
              </>
            ) : mapRows.length === 0 ? (
              <p className="fw-sanitizer-note">
                No reversible identifier mappings recorded (Mode 1 uses one-way secret redaction).
              </p>
            ) : (
              <>
                <div className="fw-sanitizer-actions" style={{ marginBottom: 8 }}>
                  <Button
                    type="button"
                    variant="secondary"
                    className="button-compact"
                    onClick={() => {
                      const stem = result.output_filename.replace(/\.[^.]+$/, '')
                      downloadCsvRows(['category', 'original', 'replacement'], mapRows, `${stem}_redaction_map.csv`)
                    }}
                  >
                    ⬇ Export Redaction Map CSV
                  </Button>
                </div>
                <DataTable
                  columns={MAP_COLUMNS}
                  rows={mapRows}
                  rowKey={(row, idx) => `${row.category}:${row.original}:${idx}`}
                  emptyMessage="No mappings."
                />
              </>
            )}
          </div>
        </section>
      )}
    </section>
  )
}
