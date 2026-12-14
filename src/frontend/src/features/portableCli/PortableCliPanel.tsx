import { Badge } from '../../components/common/Badge'
import { Button } from '../../components/common/Button'
import { CollapsibleSection } from '../../components/common/CollapsibleSection'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { FileUpload } from '../source/FileUpload'
import type { PortableCliSecretMode, SourceVendor } from '../source/types'
import { PortableCliResults } from './components/PortableCliResults'
import { riskBadgeProps, usePortableCli } from './hooks/usePortableCli'
import { DEFAULT_CATEGORY_IDS, FORTIGATE_PORTABLE_CATEGORIES } from './portableCliCategories'
import styles from './PortableCliPanel.module.css'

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
    hasLoadedFortiGate,
    effectiveSourceChoice,
    setSourceChoice,
    uploadFile,
    setUploadFile,
    selectedCategories,
    toggleCategory,
    applyPreset,
    secretMode,
    setSecretMode,
    selectedVdom,
    setSelectedVdom,
    stripVdomWrapper,
    setStripVdomWrapper,
    interfaceMap,
    setInterfaceMap,
    loading,
    error,
    statusMessage,
    setStatusMessage,
    result,
    activeTab,
    setActiveTab,
    categoryCountsById,
    handleGenerate,
    handleCopy,
    handleDownloadCli,
  } = usePortableCli(vendor, sourceEvidence)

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
        <PortableCliResults
          result={result}
          activeTab={activeTab}
          onTabChange={setActiveTab}
          onCopy={(label, text) => void handleCopy(label, text)}
          onDownload={() => void handleDownloadCli()}
        />
      )}
    </section>
  )
}
