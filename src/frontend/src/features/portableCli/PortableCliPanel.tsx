import { useId } from 'react'
import { Button } from '../../components/common/Button'
import { CollapsibleSection } from '../../components/common/CollapsibleSection'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import { ToolResultHeader } from '../../components/layout/ToolResultHeader'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { FileUpload } from '../source/FileUpload'
import type { PortableCliSecretMode, SourceVendor } from '../source/types'
import { PortableCliResults } from './components/PortableCliResults'
import { riskBadgeProps, usePortableCli } from './hooks/usePortableCli'
import { DEFAULT_CATEGORY_IDS, FORTIGATE_PORTABLE_CATEGORIES } from './portableCliCategories'
import { useToolChatSnapshot } from '../chat/workspaceChatContext'
import styles from './PortableCliPanel.module.css'

const PRESETS = [
  { id: 'recommended', label: 'Recommended', categories: DEFAULT_CATEGORY_IDS },
  { id: 'objects', label: 'Objects only', categories: ['objects'] },
  { id: 'vpn', label: 'Objects + VPN', categories: ['objects', 'vpn'] },
  { id: 'clear', label: 'Clear selection', categories: [] },
]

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
  const {
    hasLoadedFortiGate, effectiveSourceChoice, setSourceChoice, uploadFile, setUploadFile,
    selectedCategories, toggleCategory, applyPreset, secretMode, setSecretMode,
    selectedVdom, setSelectedVdom, stripVdomWrapper, setStripVdomWrapper, interfaceMap, setInterfaceMap,
    loading, error, statusMessage, setStatusMessage, result, showResults, editSettings,
    activeTab, setActiveTab, categoryCountsById, handleGenerate, handleCopy, handleDownloadCli,
  } = usePortableCli(vendor, sourceEvidence)
  const controlId = useId()
  const preset = PRESETS.find((item) => item.categories.length === selectedCategories.length &&
    item.categories.every((id) => selectedCategories.includes(id)))?.id ?? 'custom'
  const countsKnown = selectedCategories.every((id) => categoryCountsById.has(id))
  const selectedEntries = selectedCategories.reduce((sum, id) => sum + (categoryCountsById.get(id)?.entry_count ?? 0), 0)
  const sourceName = effectiveSourceChoice === 'upload' ? uploadFile?.name : currentFilename || sourceEvidence?.source_name
  const complete = showResults && result
  useToolChatSnapshot('portable_cli', {
    stage: loading ? 'running' : complete ? 'done' : error ? 'failed' : 'setup',
    vendor: 'fortigate', secret_mode: complete ? result.secret_mode : secretMode,
    categories: complete ? result.blocks.length : selectedCategories.length,
    entries: complete ? result.blocks.reduce((sum, block) => sum + block.entry_count, 0) : null,
    total_lines: complete ? result.combined_line_count : null,
    guarded_secrets: complete ? result.skipped_secrets.length : null,
    warnings: complete ? result.warnings.length : null,
    vdom_count: complete ? result.vdoms.length : null,
    interface_count: complete ? result.discovered_interfaces.length : null,
  }, complete || uploadFile)

  return (
    <section id="portable-cli-panel" className={`source-configuration fw-landing-panel fw-panel-enter ${styles.panel}${complete ? ' portable-cli-complete' : ''}`} aria-label="FortiGate Portable CLI">
      {statusMessage && <Toast message={statusMessage} onDismiss={() => setStatusMessage('')} />}
      {complete ? (
        <>
          <ToolResultHeader filename={String(sourceName || result.filename || 'Loaded configuration')} description="FortiGate" onEdit={editSettings} onBack={onBack} />
          {error && <ErrorBanner message={error} />}
          <PortableCliResults
            result={result}
            activeTab={activeTab}
            onTabChange={setActiveTab}
            onCopy={(label, text) => void handleCopy(label, text)}
            onDownload={() => void handleDownloadCli()}
          />
        </>
      ) : (
        <>
          <div className={styles.header}>
            <p className={styles.note}>Extract FortiGate CLI in dependency order for review and testing on a target device.</p>
            {onBack && <Button type="button" variant="secondary" size="compact" onClick={onBack}>Back to Read Config</Button>}
          </div>
          <fieldset className={styles.setup} disabled={loading}>
            <legend className="visually-hidden">Portable CLI settings</legend>
            {hasLoadedFortiGate && (
              <div className={styles.sourceToggle} role="radiogroup" aria-label="Configuration source">
                <label className={styles.checkLabel}>
                  <input type="radio" name={`${controlId}-source`} checked={effectiveSourceChoice === 'loaded'} onChange={() => setSourceChoice('loaded')} />
                  Use loaded FortiGate config ({currentFilename || 'Active config'})
                </label>
                <label className={styles.checkLabel}>
                  <input type="radio" name={`${controlId}-source`} checked={effectiveSourceChoice === 'upload'} onChange={() => setSourceChoice('upload')} />
                  Upload another FortiGate file
                </label>
              </div>
            )}
            {effectiveSourceChoice === 'upload' && (
              <FileUpload accept=".conf,.cfg,.txt" file={uploadFile} disabled={loading} onChange={setUploadFile}
                title="Drop a FortiGate configuration file here"
                helpText="Supports FortiGate (.conf, .cfg, .txt) · Processed in memory only" />
            )}
            <div className={styles.actionsRow}>
              <h2 className={styles.heading}>Configuration selection</h2>
              <div className={styles.preset}>
                <label htmlFor={`${controlId}-preset`}>Preset</label>
                <select id={`${controlId}-preset`} className={styles.selectInput} value={preset}
                  onChange={(event) => {
                    const item = PRESETS.find((option) => option.id === event.target.value)
                    if (item) applyPreset(item.categories)
                  }}>
                  {PRESETS.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
                  <option value="custom" disabled>Custom selection</option>
                </select>
              </div>
            </div>
            <div className={styles.selectionWrap} role="region" aria-label="Configuration categories" tabIndex={0}>
              <table className={styles.selectionTable}>
                <caption className="visually-hidden">Configuration categories and portability risks</caption>
                <thead><tr><th scope="col">Category</th><th scope="col">Entries</th><th scope="col">Compatibility</th></tr></thead>
                <tbody>
                  {FORTIGATE_PORTABLE_CATEGORIES.map((cat) => {
                    const checked = selectedCategories.includes(cat.id)
                    const stats = categoryCountsById.get(cat.id)
                    const risk = riskBadgeProps(cat.risk)
                    return (
                      <tr key={cat.id} className={checked ? styles.selectedCategory : undefined}>
                        <th scope="row">
                          <label className={styles.categoryLabel}>
                            <input type="checkbox" checked={checked} onChange={() => toggleCategory(cat.id)} />
                            <span><strong>{cat.label}</strong><small>{cat.description}</small></span>
                          </label>
                        </th>
                        <td className={styles.countCell} title={stats ? `${stats.section_count} sections` : 'Available after generation'}>{stats ? stats.entry_count.toLocaleString() : '—'}</td>
                        <td><span className={styles[risk.variant]}>{risk.text}</span></td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            {!result && <p className={styles.note}>Entry counts and source-specific options become available after the first generation.</p>}
            <div className={styles.controlsRow}>
              <div className={styles.fieldGroup}>
                <label htmlFor={`${controlId}-secret`}>Secret handling</label>
                <select id={`${controlId}-secret`} className={styles.selectInput} value={secretMode}
                  onChange={(event) => setSecretMode(event.target.value as PortableCliSecretMode)}>
                  <option value="comment_todo">Comment as # [SET MANUALLY] (recommended)</option>
                  <option value="omit">Omit secret lines completely</option>
                  <option value="redact_marker">Replace with &lt;REDACTED&gt; marker</option>
                </select>
              </div>
            </div>
            <CollapsibleSection title="Advanced options" meta={result ? `${result.discovered_interfaces.length} interfaces discovered` : 'VDOM & interface remapping'}>
              {result && (result.vdoms.length > 0 || result.discovered_interfaces.length > 0) ? (
                <div className={styles.setup}>
                  {result.vdoms.length > 0 && <>
                    <div className={styles.fieldGroup}>
                      <label htmlFor={`${controlId}-vdom`}>VDOM scope</label>
                      <select id={`${controlId}-vdom`} className={styles.selectInput} value={selectedVdom} onChange={(event) => setSelectedVdom(event.target.value)}>
                        <option value="">All VDOMs ({result.vdoms.join(', ')})</option>
                        {result.vdoms.map((vdom) => <option key={vdom} value={vdom}>{vdom}</option>)}
                      </select>
                    </div>
                    <label className={styles.checkLabel}><input type="checkbox" checked={stripVdomWrapper} onChange={(event) => setStripVdomWrapper(event.target.checked)} /> Strip config vdom wrapper (for single-VDOM target)</label>
                  </>}
                  {result.discovered_interfaces.length > 0 && <>
                    <h3 className={styles.heading}>Interface remapping</h3>
                    <p className={styles.note}>Map source interface names to target names before generating CLI again. Leave blank to retain the original name.</p>
                    <div className={styles.ifaceGrid}>
                      {result.discovered_interfaces.map((iface) => (
                        <label key={iface} className={styles.ifaceRow}>
                          <span className={styles.ifaceSource}>{iface}</span><span aria-hidden="true">→</span>
                          <input type="text" className={styles.textInput} aria-label={`Target interface for ${iface}`} placeholder={iface} value={interfaceMap[iface] ?? ''}
                            onChange={(event) => {
                              const value = event.target.value
                              setInterfaceMap((prev) => ({ ...prev, [iface]: value }))
                            }} />
                        </label>
                      ))}
                    </div>
                  </>}
                </div>
              ) : <p className={styles.note}>{result ? 'No VDOMs or interfaces discovered for this source.' : 'Generate once to discover VDOMs and interfaces, then edit settings to refine the output.'}</p>}
            </CollapsibleSection>
            <div className={styles.actionsRow}>
              <div className={styles.selectionSummary}>
                <strong>{selectedCategories.length} of {FORTIGATE_PORTABLE_CATEGORIES.length} categories selected</strong>
                {countsKnown && <small>{selectedEntries.toLocaleString()} entries in selected categories</small>}
              </div>
              <Button type="button" variant="primary" disabled={loading || selectedCategories.length === 0 || (effectiveSourceChoice === 'upload' && !uploadFile)}
                onClick={() => void handleGenerate()}>{loading ? 'Generating CLI…' : 'Generate CLI'}</Button>
            </div>
          </fieldset>
          {error && <ErrorBanner message={error} />}
        </>
      )}
    </section>
  )
}
