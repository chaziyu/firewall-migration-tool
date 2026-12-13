import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import type { WorkspaceMode } from '../../components/layout/Sidebar'
import { UNIFIED_PAIR_CATALOG } from '../migration/unifiedMigrationAdapter'
import { detectUploadKind } from './autoDetect'
import { FileUpload } from './FileUpload'
import { LiveCollection, type CollectionResult } from './LiveCollection'
import type { SourceVendor, SourceVendorOption } from './types'
import { VendorSelect } from './VendorSelect'
import panOsLogo from '../../assets/vendors/pan-os.png'
import fortigateLogo from '../../assets/vendors/fortigate.png'
import checkpointLogo from '../../assets/vendors/checkpoint.png'
import ciscoAsaLogo from '../../assets/vendors/cisco-asa.png'
import juniperLogo from '../../assets/vendors/juniper.png'

export type SourceIntakeViewProps = {
  view: 'report' | 'collect' | 'migration'
  backendStartupState: 'starting' | 'ready' | 'failed'
  onRetryBackend: () => void
  file: File | null
  loading: boolean
  error: string | null
  tsfProgress: { progress: number; message: string } | null
  maxUploadMb: number
  tsfMaxZipMb: number
  maxConfigUploadBytes: number
  liveDeviceAccess: boolean
  collectVendors: SourceVendorOption[] | null
  collectVendorsError: string | null
  activeCollectVendor: SourceVendorOption | undefined
  onSelectCollectVendor: (vendorId: SourceVendor) => void
  onCollected: (result: CollectionResult) => void
  onSelectFile: (file: File | null, openMigration?: boolean) => void
  onRetry: () => void
  onSwitchView: (view: WorkspaceMode) => void
}

export function SourceIntakeView({
  view,
  backendStartupState,
  onRetryBackend,
  file,
  loading,
  error,
  tsfProgress,
  maxUploadMb,
  tsfMaxZipMb,
  maxConfigUploadBytes,
  liveDeviceAccess,
  collectVendors,
  collectVendorsError,
  activeCollectVendor,
  onSelectCollectVendor,
  onCollected,
  onSelectFile,
  onRetry,
  onSwitchView,
}: SourceIntakeViewProps) {
  const fortigatePairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'fortigate')
  const paloAltoPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'palo_alto')
  const ciscoAsaPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'cisco_asa')
  const checkpointPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'checkpoint')

  if (view === 'report') {
    return (
      <section key="report" id="source-configuration" className="source-configuration fw-landing-panel fw-panel-enter" aria-label="Source configuration">
        <div className="fw-landing-header">
          <div className="fw-landing-eyebrow">Mode 1 · Read Config</div>
          <h2 className="fw-landing-title">Inspect firewall configurations</h2>
          <p className="fw-landing-desc">
            Audit policies, objects, interfaces, VPNs, and security posture from an exported config or TSF archive.
          </p>
        </div>

        {backendStartupState !== 'ready' && (
          <AlertBox tone={backendStartupState === 'failed' ? 'warn' : 'info'} title={backendStartupState === 'failed' ? 'Backend unavailable' : 'Starting local backend'}>
            <p>{backendStartupState === 'failed'
              ? 'Configuration analysis is unavailable. Retry the authenticated backend connection to continue.'
              : 'The workspace is ready. Upload and collection actions will be available when backend startup completes.'}</p>
            {backendStartupState === 'failed' && (
              <Button type="button" variant="secondary" onClick={onRetryBackend}>Retry backend connection</Button>
            )}
          </AlertBox>
        )}

        <FileUpload
          disabled={backendStartupState !== 'ready'}
          maxBytes={maxConfigUploadBytes}
          maxBytesForFile={(selected) =>
            detectUploadKind(selected.name) === 'tsf'
              ? tsfMaxZipMb * 1024 * 1024
              : maxConfigUploadBytes
          }
          file={file}
          onChange={(nextFile) => onSelectFile(nextFile, false)}
          title="Drop a config file or TSF archive here"
          helpText={`Auto-detects vendor · Configs up to ${maxUploadMb} MB · TSF up to ${tsfMaxZipMb} MB · Processed in memory only`}
        >
          {loading ? (
            tsfProgress ? (
              <div className="tsf-upload-progress" role="status" aria-live="polite">
                <div className="tsf-progress-track">
                  <div
                    className="tsf-progress-fill"
                    style={{ width: `${Math.round(Math.max(0.03, Math.min(1, tsfProgress.progress)) * 100)}%` }}
                  />
                </div>
                <div className="tsf-progress-meta">
                  <span>{tsfProgress.message}</span>
                  <span>{Math.round(tsfProgress.progress * 100)}%</span>
                </div>
              </div>
            ) : (
              <LoadingState label="Detecting vendor and preparing configuration inventory…" />
            )
          ) : error ? (
            <>
              <ErrorBanner message={error} />
              <Button type="button" className="text-button" onClick={onRetry}>Retry</Button>
            </>
          ) : null}
        </FileUpload>

        <div className="fw-supported-strip" aria-label="Supported configuration formats">
          <span className="fw-supported-label">Supported formats</span>
          <div className="fw-supported-chips">
            <span className="fw-supported-chip"><img src={panOsLogo} alt="" className="fw-supported-chip-logo" /><strong>PAN-OS</strong> <code>.xml</code></span>
            <span className="fw-supported-chip"><img src={fortigateLogo} alt="" className="fw-supported-chip-logo" /><strong>FortiGate</strong> <code>.conf · .cfg · .txt</code></span>
            <span className="fw-supported-chip"><img src={checkpointLogo} alt="" className="fw-supported-chip-logo" /><strong>Check Point</strong> <code>initial · .json · .txt · .cfg</code></span>
            <span className="fw-supported-chip"><img src={ciscoAsaLogo} alt="" className="fw-supported-chip-logo" /><strong>Cisco ASA</strong> <code>.cfg · .txt · .conf</code></span>
            <span className="fw-supported-chip"><img src={juniperLogo} alt="" className="fw-supported-chip-logo" /><strong>Juniper SRX</strong> <code>.set · .txt · .conf</code></span>
            <span className="fw-supported-chip"><img src={panOsLogo} alt="" className="fw-supported-chip-logo" /><strong>PA TSF</strong> <code>.zip · .tgz · .tar.gz</code></span>
          </div>
        </div>
      </section>
    )
  }

  if (view === 'collect') {
    return (
      <section key="collect" id="live-collection-panel" className="source-configuration fw-landing-panel fw-panel-enter" aria-label="Live device collection">
        <div className="fw-landing-header">
          <div className="fw-landing-eyebrow">Mode 2 · Live Collect</div>
          <h2 className="fw-landing-title">Collect configuration from a live firewall</h2>
          <p className="fw-landing-desc">
            Connect read-only to a supported firewall appliance to retrieve its running configuration, open the full analysis report, and save a reusable JSON snapshot.
          </p>
        </div>

        {backendStartupState === 'starting' ? (
          <AlertBox tone="info" title="Starting local backend">
            <p>Live collection will be available when backend startup completes.</p>
          </AlertBox>
        ) : backendStartupState === 'failed' ? (
          <AlertBox tone="warn" title="Backend unavailable">
            <p>Live collection cannot start until the authenticated backend connection is restored.</p>
            <Button type="button" variant="secondary" onClick={onRetryBackend}>Retry backend connection</Button>
          </AlertBox>
        ) : !liveDeviceAccess ? (
          <div className="fw-mode-notice">
            <AlertBox tone="info" title="Available in Local / Desktop mode only">
              <p>
                Live device collection is disabled in public web mode because it requires direct loopback access (<code>WEB_MODE=local</code>). Use Read Config to upload an exported configuration or snapshot instead.
              </p>
            </AlertBox>
            <div className="fw-landing-actions">
              <Button type="button" variant="secondary" onClick={() => onSwitchView('report')}>
                Switch to Read Config
              </Button>
            </div>
          </div>
        ) : collectVendorsError ? (
          <ErrorBanner message={collectVendorsError} />
        ) : collectVendors === null ? (
          <LoadingState label="Loading live collection connectors…" />
        ) : collectVendors.length === 0 ? (
          <AlertBox tone="warn" title="No live collection connectors available">
            <p>No vendors reported live collection support on this server.</p>
          </AlertBox>
        ) : (
          <div className="fw-collect-body">
            <VendorSelect
              value={activeCollectVendor?.vendor_id ?? ''}
              onChange={onSelectCollectVendor}
              vendors={collectVendors}
            />
            <LiveCollection
              vendor={activeCollectVendor}
              onCollected={onCollected}
            />
          </div>
        )}
      </section>
    )
  }

  return (
    <section key="migration" id="convert-config-panel" className="source-configuration fw-landing-panel fw-panel-enter" aria-label="Convert configuration">
      <div className="fw-landing-header">
        <div className="fw-landing-eyebrow">Mode 3 · Convert Config</div>
        <h2 className="fw-landing-title">Convert firewall configurations</h2>
        <p className="fw-landing-desc">
          Upload a FortiGate, Palo Alto PAN-OS, or Cisco ASA configuration to jump straight into target platform selection, interface/zone mapping, and target CLI/JSON generation.
        </p>
      </div>

      <div className="fw-migration-pairs-grid" aria-label="Supported migration pairs">
        <div className="vendor-card">
          <div className="vendor-card-head">
            <div>
              <h3>From FortiGate (.conf · .cfg · .txt)</h3>
              <p>Convert FortiOS policies, objects, NAT, routes, and VPNs</p>
            </div>
            <span className="fw-badge fw-badge-warn">{fortigatePairs.length} targets</span>
          </div>
          <div className="vendor-card-meta">
            {fortigatePairs.map((pair) => (
              <span key={pair.id} className="fw-badge fw-badge-muted">{pair.targetLabel}</span>
            ))}
          </div>
        </div>

        <div className="vendor-card">
          <div className="vendor-card-head">
            <div>
              <h3>From Palo Alto PAN-OS (.xml)</h3>
              <p>Convert PAN-OS security rules, objects, zones, NAT, and VPNs</p>
            </div>
            <span className="fw-badge fw-badge-info">{paloAltoPairs.length} targets</span>
          </div>
          <div className="vendor-card-meta">
            {paloAltoPairs.map((pair) => (
              <span key={pair.id} className="fw-badge fw-badge-muted">{pair.targetLabel}</span>
            ))}
          </div>
        </div>

        <div className="vendor-card">
          <div className="vendor-card-head">
            <div>
              <h3>From Cisco ASA (.cfg · .conf · .txt)</h3>
              <p>Convert ASA ACLs, objects, NAT, routes, and site-to-site VPNs</p>
            </div>
            <span className="fw-badge fw-badge-info">{ciscoAsaPairs.length} targets</span>
          </div>
          <div className="vendor-card-meta">
            {ciscoAsaPairs.map((pair) => (
              <span key={pair.id} className="fw-badge fw-badge-muted">{pair.targetLabel}</span>
            ))}
          </div>
        </div>

        <div className="vendor-card">
          <div className="vendor-card-head">
            <div>
              <h3>From Check Point R81 (.json · .txt · .cfg)</h3>
              <p>Convert Check Point objects, rules, NAT, and Gaia routing</p>
            </div>
            <span className="fw-badge fw-badge-info">{checkpointPairs.length} targets</span>
          </div>
          <div className="vendor-card-meta">
            {checkpointPairs.map((pair) => (
              <span key={pair.id} className="fw-badge fw-badge-muted">{pair.targetLabel}</span>
            ))}
          </div>
        </div>
      </div>

      {backendStartupState !== 'ready' && (
        <AlertBox tone={backendStartupState === 'failed' ? 'warn' : 'info'} title={backendStartupState === 'failed' ? 'Backend unavailable' : 'Starting local backend'}>
          <p>{backendStartupState === 'failed'
            ? 'Migration preparation needs a ready backend connection. Retry before selecting a source configuration.'
            : 'The migration workspace is ready. Source upload will be available when backend startup completes.'}</p>
          {backendStartupState === 'failed' && (
            <Button type="button" variant="secondary" onClick={onRetryBackend}>Retry backend connection</Button>
          )}
        </AlertBox>
      )}

      <FileUpload
        disabled={backendStartupState !== 'ready'}
        maxBytes={maxConfigUploadBytes}
        file={file}
        onChange={(nextFile) => onSelectFile(nextFile, true)}
        title="Drop source configuration (.xml, .conf, .cfg, .txt, .json) to start conversion"
        helpText={`FortiGate, Palo Alto PAN-OS, Cisco ASA, or Check Point configs up to ${maxUploadMb} MB · Opens directly on Convert / Migrate`}
      >
        {loading ? (
          <LoadingState label="Detecting vendor and preparing conversion workspace…" />
        ) : error ? (
          <>
            <ErrorBanner message={error} />
            <Button type="button" className="text-button" onClick={onRetry}>Retry</Button>
          </>
        ) : null}
      </FileUpload>

      {liveDeviceAccess && (
        <div className="fw-landing-actions">
          <Button
            type="button"
            variant="secondary"
            className="button-compact"
            onClick={() => onSwitchView('collect')}
          >
            Or collect from a live device
          </Button>
        </div>
      )}
    </section>
  )
}
