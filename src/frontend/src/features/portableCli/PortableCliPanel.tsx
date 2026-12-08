import { useMemo, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Badge } from '../../components/common/Badge'
import { Button } from '../../components/common/Button'
import { CollapsibleSection } from '../../components/common/CollapsibleSection'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import { tabKeyboard } from '../../components/common/tabKeyboard'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { saveBlobWithFallback } from '../../utils/desktop'
import { FileUpload } from '../source/FileUpload'
import {
  generateFortiGatePortableCliLoaded,
  generateFortiGatePortableCliUpload,
} from '../source/sourceApi'
import type {
  PortableCliCategory,
  PortableCliResponse,
  PortableCliRisk,
  PortableCliSecretMode,
  PortableCliSkippedSecret,
  SourceVendor,
} from '../source/types'
import { DEFAULT_CATEGORY_IDS, FORTIGATE_PORTABLE_CATEGORIES } from './portableCliCategories'
import styles from './PortableCliPanel.module.css'

type OutputTab = 'parts' | 'combined' | 'secrets'

const SECRET_COLUMNS: DataTableColumn<PortableCliSkippedSecret>[] = [
  { key: 'vdom', label: 'VDOM / Scope', cellText: (row) => row.vdom || 'root' },
  { key: 'section', label: 'Section', mono: true, sortable: true, cellText: (row) => row.section },
  { key: 'object_name', label: 'Object', mono: true, sortable: true, cellText: (row) => row.object_name || '—' },
  { key: 'key', label: 'Secret Field', mono: true, sortable: true, cellText: (row) => row.key },
]

function riskBadgeProps(risk: PortableCliRisk): { variant: 'allow' | 'warn' | 'info' | 'deny'; text: string } {
  if (risk === 'safe') return { variant: 'allow', text: 'Portable' }
  if (risk === 'warn') return { variant: 'warn', text: 'Check refs / secrets' }
  if (risk === 'model_dependent') return { variant: 'info', text: 'Model-dependent' }
  return { variant: 'deny', text: 'Hardware / HA risk' }
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      /* Fall back to textarea execCommand below. */
    }
  }
  if (typeof document !== 'undefined' && typeof document.execCommand === 'function') {
    const area = document.createElement('textarea')
    area.value = text
    area.setAttribute('readonly', '')
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    try {
      return document.execCommand('copy')
    } finally {
      document.body.removeChild(area)
    }
  }
  return false
}

export function PortableCliPanel({
  vendor,
  sourceEvidence,
  currentFilename,
  onBack,
}: {
  vendor?: SourceVendor
  sourceEvidence?: SourceEvidence | null
  currentFilename?: string
  onBack?: () => void
}) {
  const hasLoadedFortiGate = Boolean(sourceEvidence && vendor === 'fortigate')
  const [sourceChoice, setSourceChoice] = useState<'loaded' | 'upload'>(hasLoadedFortiGate ? 'loaded' : 'upload')
  const [uploadFile, setUploadFile] = useState<File | null>(null)
  const [selectedCategories, setSelectedCategories] = useState<string[]>(DEFAULT_CATEGORY_IDS)
  const [secretMode, setSecretMode] = useState<PortableCliSecretMode>('comment_todo')
  const [selectedVdom, setSelectedVdom] = useState<string>('')
  const [stripVdomWrapper, setStripVdomWrapper] = useState(false)
  const [interfaceMap, setInterfaceMap] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [statusMessage, setStatusMessage] = useState('')
  const [result, setResult] = useState<PortableCliResponse | null>(null)
  const [activeTab, setActiveTab] = useState<OutputTab>('parts')

  const effectiveSourceChoice = hasLoadedFortiGate ? sourceChoice : 'upload'

  const categoryCountsById = useMemo(() => {
    const map = new Map<string, PortableCliCategory>()
    for (const cat of result?.available_categories ?? []) {
      map.set(cat.id, cat)
    }
    return map
  }, [result])

  function toggleCategory(id: string) {
    setSelectedCategories((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    )
  }

  function applyPreset(ids: string[]) {
    setSelectedCategories(ids)
  }

  async function handleGenerate(override?: Partial<{
    categories: string[]
    secretMode: PortableCliSecretMode
    vdom: string
    stripVdom: boolean
  }>) {
    setError(null)
    setStatusMessage('')
    const cats = override?.categories ?? selectedCategories
    const secMode = override?.secretMode ?? secretMode
    const vdomVal = override?.vdom ?? selectedVdom
    const stripVal = override?.stripVdom ?? stripVdomWrapper

    if (cats.length === 0) {
      setError('Select at least one FortiGate configuration category to copy.')
      return
    }
    if (effectiveSourceChoice === 'upload' && !uploadFile) {
      setError('Choose a FortiGate (.conf, .cfg, .txt) configuration file first.')
      return
    }

    const options = {
      categories: cats,
      secret_mode: secMode,
      ...(vdomVal ? { vdoms: [vdomVal] } : {}),
      strip_vdom_wrapper: stripVal,
      interface_map: interfaceMap,
    }

    setLoading(true)
    try {
      const res = effectiveSourceChoice === 'loaded' && sourceEvidence
        ? await generateFortiGatePortableCliLoaded(sourceEvidence, options)
        : await generateFortiGatePortableCliUpload(uploadFile!, options)
      setResult(res)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Portable CLI generation failed.')
    } finally {
      setLoading(false)
    }
  }

  async function handleCopy(label: string, text: string) {
    const ok = await copyTextToClipboard(text)
    if (ok) {
      setStatusMessage(`Copied ${label} (${text.split(/\r?\n/).length.toLocaleString()} lines) to clipboard.`)
    } else {
      setError('Clipboard copy failed in this browser context. Use Download .cli instead.')
    }
  }

  async function handleDownloadCli() {
    if (!result || !result.combined_cli) return
    const blob = new Blob([result.combined_cli], { type: 'text/plain;charset=utf-8' })
    const saved = await saveBlobWithFallback(blob, result.output_filename)
    if (saved.status === 'saved') {
      setStatusMessage(`Saved: ${saved.path || saved.filename}`)
    } else if (saved.status === 'downloaded') {
      setStatusMessage(`Download started: ${saved.filename}`)
    }
  }

  return (
    <section id="portable-cli-panel" className={`source-configuration fw-landing-panel fw-panel-enter ${styles.panel}`} aria-label="FortiGate Portable CLI">
      <div className={styles.header}>
        <div className="fw-landing-header">
          <div className="fw-landing-eyebrow">Mode 5 · Portable CLI (FortiGate)</div>
          <h2 className="fw-landing-title">Copy portable FortiGate CLI by part</h2>
          <p className="fw-landing-desc">
            Extract selected FortiOS sections in dependency order with passwords guarded and optional interface remapping so you can test settings on another FortiGate model.
          </p>
        </div>
        {onBack && (
          <Button type="button" variant="secondary" size="compact" onClick={onBack}>
            ← Back
          </Button>
        )}
      </div>

      {hasLoadedFortiGate && (
        <div className={styles.sourceToggle} role="radiogroup" aria-label="Configuration source">
          <label className={styles.radioLabel}>
            <input
              type="radio"
              name="portable-cli-source"
              checked={effectiveSourceChoice === 'loaded'}
              onChange={() => setSourceChoice('loaded')}
            />
            <span>Use loaded FortiGate config ({currentFilename || 'Active config'})</span>
          </label>
          <label className={styles.radioLabel}>
            <input
              type="radio"
              name="portable-cli-source"
              checked={effectiveSourceChoice === 'upload'}
              onChange={() => setSourceChoice('upload')}
            />
            <span>Upload another FortiGate file (.conf, .cfg, .txt)</span>
          </label>
        </div>
      )}

      {effectiveSourceChoice === 'upload' && (
        <FileUpload
          accept=".conf,.cfg,.txt"
          file={uploadFile}
          onChange={setUploadFile}
          title="Drop a FortiGate configuration file here"
          helpText="Supports FortiGate (.conf, .cfg, .txt) · Processed in memory only"
        />
      )}

      <div className={styles.presetsRow} aria-label="Quick category presets">
        <span className={styles.presetsLabel}>Presets:</span>
        <Button type="button" variant="secondary" size="compact" onClick={() => applyPreset(DEFAULT_CATEGORY_IDS)}>
          Recommended (Objects + Profiles + Routing + Policies)
        </Button>
        <Button type="button" variant="secondary" size="compact" onClick={() => applyPreset(['objects'])}>
          Objects Only
        </Button>
        <Button type="button" variant="secondary" size="compact" onClick={() => applyPreset(['objects', 'vpn'])}>
          Objects + VPN
        </Button>
        <Button type="button" variant="secondary" size="compact" onClick={() => applyPreset([])}>
          Clear
        </Button>
      </div>

      <div className={styles.categoryGrid} role="group" aria-label="FortiGate sections to copy">
        {FORTIGATE_PORTABLE_CATEGORIES.map((cat) => {
          const checked = selectedCategories.includes(cat.id)
          const stats = categoryCountsById.get(cat.id)
          const badge = riskBadgeProps(cat.risk)
          return (
            <label
              key={cat.id}
              className={`${styles.categoryCard}${checked ? ` ${styles.categoryCardActive}` : ''}`}
            >
              <div className={styles.categoryTop}>
                <span className={styles.categoryTitle}>
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleCategory(cat.id)}
                  />
                  <span>{cat.label}</span>
                </span>
                <Badge variant={badge.variant}>{badge.text}</Badge>
              </div>
              <span className={styles.categoryDesc}>{cat.description}</span>
              {stats && (
                <span className={styles.categoryMeta}>
                  {stats.section_count} section(s) · {stats.entry_count.toLocaleString()} entries
                </span>
              )}
            </label>
          )
        })}
      </div>

      <div className={styles.controlsBox}>
        <div className={styles.controlsRow}>
          <div className={styles.fieldGroup}>
            <label htmlFor="portable-cli-secret-mode">Password &amp; secret handling</label>
            <select
              id="portable-cli-secret-mode"
              className={styles.selectInput}
              value={secretMode}
              onChange={(e) => setSecretMode(e.target.value as PortableCliSecretMode)}
            >
              <option value="comment_todo">Comment as # [SET MANUALLY] (Recommended for CLI)</option>
              <option value="omit">Omit secret lines completely</option>
              <option value="redact_marker">Replace with &lt;REDACTED&gt; marker</option>
            </select>
          </div>

          {result && result.vdoms.length > 0 && (
            <>
              <div className={styles.fieldGroup}>
                <label htmlFor="portable-cli-vdom">VDOM scope</label>
                <select
                  id="portable-cli-vdom"
                  className={styles.selectInput}
                  value={selectedVdom}
                  onChange={(e) => setSelectedVdom(e.target.value)}
                >
                  <option value="">All VDOMs ({result.vdoms.join(', ')})</option>
                  {result.vdoms.map((v) => (
                    <option key={v} value={v}>{v}</option>
                  ))}
                </select>
              </div>
              <label className={styles.checkLabel}>
                <input
                  type="checkbox"
                  checked={stripVdomWrapper}
                  onChange={(e) => setStripVdomWrapper(e.target.checked)}
                />
                <span>Strip <code>config vdom</code> wrapper (for single-VDOM target)</span>
              </label>
            </>
          )}
        </div>

        {result && result.discovered_interfaces.length > 0 && (
          <CollapsibleSection
            title="Optional Interface Remap (for different hardware models)"
            meta={`${result.discovered_interfaces.length} discovered`}
          >
            <p className={styles.note} style={{ marginBottom: 8 }}>
              Map source interface names (e.g. <code>wan1</code> → <code>port1</code>) before copying policies or routes, then click Generate CLI again.
            </p>
            <div className={styles.ifaceGrid}>
              {result.discovered_interfaces.map((iface) => (
                <div key={iface} className={styles.ifaceRow}>
                  <span className={styles.ifaceSource}>{iface}</span>
                  <span>→</span>
                  <input
                    type="text"
                    className={styles.textInput}
                    aria-label={`Target interface for ${iface}`}
                    placeholder={iface}
                    value={interfaceMap[iface] ?? ''}
                    onChange={(e) => {
                      const val = e.target.value
                      setInterfaceMap((prev) => ({ ...prev, [iface]: val }))
                    }}
                  />
                </div>
              ))}
            </div>
          </CollapsibleSection>
        )}
      </div>

      <div className={styles.actionsRow}>
        <Button
          type="button"
          variant="primary"
          disabled={loading || selectedCategories.length === 0 || (effectiveSourceChoice === 'upload' && !uploadFile)}
          onClick={() => void handleGenerate()}
        >
          {loading ? 'Generating CLI…' : result ? 'Regenerate Portable CLI' : 'Generate Portable CLI'}
        </Button>
      </div>

      {error && <ErrorBanner message={error} />}
      {statusMessage && <Toast message={statusMessage} onDismiss={() => setStatusMessage('')} />}

      {result && (
        <section className="fw-card" aria-label="Portable CLI output">
          {result.warnings.length > 0 && (
            <AlertBox tone="warn" title="Review before pasting onto target FortiGate">
              <ul style={{ margin: '4px 0 0', paddingLeft: 18 }}>
                {result.warnings.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
            </AlertBox>
          )}

          <div className={styles.actionsRow} style={{ marginTop: result.warnings.length > 0 ? 12 : 0 }}>
            <Button
              type="button"
              variant="primary"
              disabled={!result.combined_cli}
              onClick={() => void handleCopy('All Selected CLI', result.combined_cli)}
            >
              Copy All Selected CLI ({result.combined_line_count.toLocaleString()} lines)
            </Button>
            <Button
              type="button"
              variant="secondary"
              disabled={!result.combined_cli}
              onClick={() => void handleDownloadCli()}
            >
              Download {result.output_filename}
            </Button>
          </div>

          <nav className="report-object-tabs fw-tablist" style={{ marginTop: 14 }} role="tablist" aria-label="Portable CLI views" onKeyDown={tabKeyboard}>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'parts'}
              className={`fw-tab-btn${activeTab === 'parts' ? ' active' : ''}`}
              onClick={() => setActiveTab('parts')}
            >
              By Part ({result.blocks.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'combined'}
              className={`fw-tab-btn${activeTab === 'combined' ? ' active' : ''}`}
              onClick={() => setActiveTab('combined')}
            >
              Combined CLI
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'secrets'}
              className={`fw-tab-btn${activeTab === 'secrets' ? ' active' : ''}`}
              onClick={() => setActiveTab('secrets')}
            >
              Guarded Secrets ({result.skipped_secrets.length})
            </button>
          </nav>

          <div style={{ marginTop: 12 }}>
            {activeTab === 'parts' ? (
              result.blocks.length === 0 ? (
                <p className={styles.note}>No matching configuration blocks found for the selected categories.</p>
              ) : (
                <div className={styles.blockList}>
                  {result.blocks.map((block) => {
                    const badge = riskBadgeProps(block.risk)
                    return (
                      <article key={block.id} className={styles.blockCard}>
                        <div className={styles.blockHead}>
                          <div className={styles.blockTitle}>
                            <span>{block.label}</span>
                            <Badge variant={badge.variant}>{badge.text}</Badge>
                            <span className={styles.blockStats}>
                              {block.entry_count.toLocaleString()} entries · {block.line_count.toLocaleString()} lines
                              {block.secret_count > 0 ? ` · ${block.secret_count} secret(s) guarded` : ''}
                            </span>
                          </div>
                          <Button
                            type="button"
                            variant="secondary"
                            size="compact"
                            onClick={() => void handleCopy(block.label, block.cli_text)}
                          >
                            Copy {block.label} CLI
                          </Button>
                        </div>
                        <pre className={styles.codePreview}>{block.cli_text}</pre>
                      </article>
                    )
                  })}
                </div>
              )
            ) : activeTab === 'combined' ? (
              result.combined_cli ? (
                <pre className={styles.codePreview}>{result.combined_cli}</pre>
              ) : (
                <p className={styles.note}>No CLI commands generated for the selected categories.</p>
              )
            ) : result.skipped_secrets.length === 0 ? (
              <p className={styles.note}>No password, PSK, or certificate fields matched inside the selected sections.</p>
            ) : (
              <DataTable
                columns={SECRET_COLUMNS}
                rows={result.skipped_secrets}
                rowKey={(row, idx) => `${row.vdom}:${row.section}:${row.object_name}:${row.key}:${idx}`}
                emptyMessage="No guarded secrets."
              />
            )}
          </div>
        </section>
      )}
    </section>
  )
}
