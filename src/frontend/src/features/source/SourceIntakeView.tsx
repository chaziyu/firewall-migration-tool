import { lazy, Suspense, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LinearProgress } from '../../components/common/LinearProgress'
import { LoadingState } from '../../components/common/LoadingState'
import type { WorkspaceMode } from '../../components/layout/Sidebar'
import { UNIFIED_PAIR_CATALOG } from '../migration/adapters/contracts'
import { getDesktopApi } from '../../platform/desktop/bridge'
import { detectUploadKind } from './autoDetect'
import { CHECKPOINT_BACKUP_MAX_BYTES } from './checkpointBackupApi'
import { FileUpload } from './FileUpload'
import { FmcBackupSelection, type FmcSelectionState } from './FmcBackupSelection'
import { FMC_BACKUP_MAX_BYTES, type FmcBackupCatalog } from './fmcBackupApi'
import { browserArchiveRuntime, BROWSER_FMC_BYTES, BROWSER_TSF_BYTES } from './browserArchive'
import type { CollectionResult } from './LiveCollection'
import type { SourceVendor, SourceVendorOption } from './types'
import { VendorSelect } from './VendorSelect'
import panOsLogo from '../../assets/vendors/pan-os.png'
import fortigateLogo from '../../assets/vendors/fortigate.png'
import checkpointLogo from '../../assets/vendors/checkpoint.png'
import ciscoAsaLogo from '../../assets/vendors/cisco-asa.png'
import juniperLogo from '../../assets/vendors/juniper.png'

const LiveCollection = lazy(() => import('./LiveCollection').then(module => ({ default: module.LiveCollection })))

export type SourceIntakeViewProps = {
  view: 'report' | 'collect' | 'migration'
  backendStartupState: 'starting' | 'ready' | 'failed'
  onRetryBackend: () => void
  file: File | null
  nativeArchiveName?: string | null
  onOpenNativeBackup?: () => Promise<void>
  loading: boolean
  error: string | null
  tsfProgress: { progress: number; message: string; indeterminate?: boolean } | null
  backupCatalog?: FmcBackupCatalog | null
  onSelectBackup?: (archiveId: string, revision: string, cliMember?: string) => Promise<void>
  backupSelection: FmcSelectionState | null
  onBackupSelectionChange: (state: FmcSelectionState) => void
  maxUploadMb: number
  tsfMaxZipMb: number
  maxConfigUploadBytes: number
  liveDeviceAccess: boolean
  collectVendors: SourceVendorOption[] | null
  collectVendorsError: string | null
  activeCollectVendor: SourceVendorOption | undefined
  onSelectCollectVendor: (vendorId: SourceVendor) => void
  onCollected: (result: CollectionResult) => void
  onSelectFile: (file: File | null, openMigration?: boolean, checkpointBackup?: boolean) => void
  onCancelArchive: () => void
  onRetry: () => void
  onSwitchView: (view: WorkspaceMode) => void
}

export function SourceIntakeView({
  view,
  backendStartupState,
  onRetryBackend,
  file,
  nativeArchiveName,
  onOpenNativeBackup,
  loading,
  error,
  tsfProgress,
  backupCatalog,
  onSelectBackup,
  backupSelection,
  onBackupSelectionChange,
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
  onCancelArchive,
  onRetry,
  onSwitchView,
}: SourceIntakeViewProps) {
  const [checkpointBackup, setCheckpointBackup] = useState(false)
  const browserRuntime = import.meta.env.VITE_BROWSER_RUNTIME === '1'
  const fmcEnabled = liveDeviceAccess || browserArchiveRuntime
  const nativeFmcAvailable = liveDeviceAccess && Boolean(getDesktopApi()?.open_fmc_backup && onOpenNativeBackup)
  const checkpointEnabled = liveDeviceAccess && !browserRuntime
  const fmcLimit = browserArchiveRuntime ? BROWSER_FMC_BYTES : FMC_BACKUP_MAX_BYTES
  const tsfLimit = browserArchiveRuntime ? BROWSER_TSF_BYTES : tsfMaxZipMb * 1024 * 1024
  const fileSelectionDisabled = browserRuntime ? backendStartupState === 'failed' : backendStartupState !== 'ready'
  const fortigatePairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'fortigate')
  const paloAltoPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'palo_alto')
  const ciscoAsaPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'cisco_asa')
  const checkpointPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'checkpoint')

  if (view === 'report') {
    if (backupCatalog && (file || nativeArchiveName) && onSelectBackup && fmcEnabled) {
      return (
        <section className="source-configuration fmc-workspace" aria-label="FMC backup selection">
          {nativeArchiveName ? <div className="selected-file">
            <div className="selected-file-header">
              <div className="selected-file-details"><strong>{nativeArchiveName}</strong>
                <small>{backupCatalog.archive_groups} archive groups · {backupCatalog.revisions.length} revisions</small></div>
              <Button type="button" variant="secondary" disabled={loading} onClick={() => void onOpenNativeBackup?.()}>Replace</Button>
              <Button type="button" className="text-button" disabled={loading} onClick={() => onSelectFile(null, false)}>Remove</Button>
            </div>
          </div> : <FileUpload file={file} onChange={next => onSelectFile(next, false)} browserPicker disabled={loading || fileSelectionDisabled}
            maxBytes={maxConfigUploadBytes} maxBytesForFile={selected => detectUploadKind(selected.name) === 'fmc_backup'
              ? fmcLimit : detectUploadKind(selected.name) === 'tsf' ? tsfLimit : maxConfigUploadBytes}
            description={backupCatalog.archive_groups + ' archive groups · ' + backupCatalog.revisions.length + ' revisions'} />}
          {error && <ErrorBanner message={error} />}
          {loading && <div role="status"><LoadingState label={tsfProgress?.message ?? 'Processing archive…'} />
            <Button type="button" variant="secondary" onClick={onCancelArchive}>Cancel</Button></div>}
          <FmcBackupSelection key={backupCatalog.backup_id} catalog={backupCatalog} selection={backupSelection}
            onChange={onBackupSelectionChange} onSelect={onSelectBackup} loading={loading} />
        </section>
      )
    }
    return (
      <section key="report" id="source-configuration" className="source-configuration fw-landing-panel fw-panel-enter" aria-label="Source configuration">
        <p className="fw-landing-desc">Inspect and audit firewall configurations or archives.</p>

        {browserRuntime && backendStartupState === 'starting' && !loading && <p className="fw-landing-desc" role="status">Starting local runtime… You can select a file now.</p>}
        {backendStartupState !== 'ready' && !(browserRuntime && backendStartupState === 'starting') && (
          <AlertBox tone={backendStartupState === 'failed' ? 'warn' : 'info'} title={backendStartupState === 'failed' ? 'Backend unavailable' : 'Starting local backend'}>
            <p>{backendStartupState === 'failed'
              ? (browserRuntime ? 'The local runtime failed. Retry to reload the application.' : 'Configuration analysis is unavailable. Retry the authenticated backend connection to continue.')
              : 'The workspace is ready. Upload and collection actions will be available when backend startup completes.'}</p>
            {backendStartupState === 'failed' && (
              <Button type="button" variant="secondary" onClick={onRetryBackend}>Retry backend connection</Button>
            )}
          </AlertBox>
        )}

        {nativeFmcAvailable && <div className="fw-landing-actions">
          <Button type="button" variant="secondary" disabled={loading || fileSelectionDisabled}
            onClick={() => void onOpenNativeBackup?.()}>Open FMC TAR directly</Button>
        </div>}
        {nativeArchiveName && <div className="selected-file">
          <div className="selected-file-header">
            <div className="selected-file-details"><strong>{nativeArchiveName}</strong><small>Local archive</small></div>
            {!loading && <Button type="button" className="text-button" onClick={() => onSelectFile(null, false)}>Remove</Button>}
          </div>
          {loading ? <div className="selected-file-status">
            <LoadingState label={tsfProgress?.message ?? 'Indexing FMC archive…'} />
            <Button type="button" variant="secondary" onClick={onCancelArchive}>Cancel</Button>
          </div> : error ? <div className="selected-file-status"><ErrorBanner message={error} />
            <Button type="button" className="text-button" onClick={onRetry}>Retry</Button>
          </div> : null}
        </div>}
        {!nativeArchiveName && checkpointEnabled && <label className="fw-landing-desc"><input type="checkbox" checked={checkpointBackup} disabled={Boolean(file) || loading} onChange={(event) => setCheckpointBackup(event.currentTarget.checked)} /> Read Check Point native backup (.tgz / .tar.gz, experimental)</label>}
        {!nativeArchiveName && <FileUpload
          accept={checkpointEnabled && checkpointBackup ? '.tgz,.tar.gz' : undefined}
          disabled={fileSelectionDisabled || (loading && (Boolean(nativeArchiveName) || checkpointBackup || detectUploadKind(file?.name ?? '') === 'fmc_backup'))}
          browserPicker={fmcEnabled}
          maxBytes={maxConfigUploadBytes}
          maxBytesForFile={(selected) =>
            checkpointEnabled && checkpointBackup
              ? Math.min(CHECKPOINT_BACKUP_MAX_BYTES, maxConfigUploadBytes)
              : detectUploadKind(selected.name) === 'fmc_backup' && fmcEnabled
              ? fmcLimit
              : detectUploadKind(selected.name) === 'tsf'
                ? tsfLimit
                : maxConfigUploadBytes
          }
          file={file}
          onChange={(nextFile) => onSelectFile(nextFile, false, checkpointEnabled && checkpointBackup)}
          title={checkpointEnabled && checkpointBackup ? 'Drop a Check Point native backup here' : fmcEnabled ? 'Drop a config file or backup archive here' : 'Drop a config or TSF archive here'}
          helpText={checkpointEnabled && checkpointBackup ? `Gaia configuration and partial management evidence · Up to ${Math.min(512, maxUploadMb)} MiB` : `Auto-detects vendor · Configs up to ${maxUploadMb} MB · TSF up to ${browserArchiveRuntime ? '512' : tsfMaxZipMb} MiB${fmcEnabled ? ` · FMC TAR up to ${browserArchiveRuntime ? '2' : '4'} GiB` : ''}`}
        >
          {loading ? (
            tsfProgress?.indeterminate ? (
              <><LoadingState label={tsfProgress.message} />
                {(browserRuntime || detectUploadKind(file?.name ?? '') === 'fmc_backup') && <Button type="button" variant="secondary" onClick={onCancelArchive}>Cancel</Button>}</>
            ) : tsfProgress ? (
              <><LinearProgress value={tsfProgress.progress} label="Archive processing" detail={tsfProgress.message} />
                {(browserRuntime || detectUploadKind(file?.name ?? '') === 'fmc_backup') && <Button type="button" variant="secondary" onClick={onCancelArchive}>Cancel</Button>}</>
            ) : (
              <LoadingState label={checkpointBackup ? 'Reading Check Point backup…' : detectUploadKind(file?.name ?? '') === 'fmc_backup' ? 'Processing FMC backup archive…' : 'Detecting vendor and preparing configuration inventory…'} />
            )
          ) : error ? (
            <>
              <ErrorBanner message={error} />
              <Button type="button" className="text-button" onClick={onRetry}>Retry</Button>
            </>
          ) : null}
        </FileUpload>}

        <div className="fw-supported-strip" aria-label="Supported configuration formats">
          <span className="fw-supported-label">Supported formats</span>
          <div className="fw-supported-chips">
            <span className="fw-supported-chip"><img src={panOsLogo} alt="" className="fw-supported-chip-logo" /><strong>PAN-OS</strong> <code>.xml</code></span>
            <span className="fw-supported-chip"><img src={fortigateLogo} alt="" className="fw-supported-chip-logo" /><strong>FortiGate</strong> <code>.conf · .cfg · .txt</code></span>
            <span className="fw-supported-chip"><img src={checkpointLogo} alt="" className="fw-supported-chip-logo" /><strong>Check Point</strong> <code>initial · .json · .txt · .cfg</code></span>
            <span className="fw-supported-chip"><img src={ciscoAsaLogo} alt="" className="fw-supported-chip-logo" /><strong>Cisco ASA</strong> <code>.cfg · .txt · .conf</code></span>
            <span className="fw-supported-chip"><img src={juniperLogo} alt="" className="fw-supported-chip-logo" /><strong>Juniper SRX</strong> <code>.set · .txt · .conf</code></span>
            {fmcEnabled && <span className="fw-supported-chip"><strong>Cisco FMC</strong> <code>.tar (experimental)</code></span>}
            <span className="fw-supported-chip"><img src={panOsLogo} alt="" className="fw-supported-chip-logo" /><strong>PA TSF</strong> <code>.zip · .tgz · .tar.gz</code></span>
          </div>
        </div>
      </section>
    )
  }

  if (view === 'collect') {
    return (
      <section key="collect" id="live-collection-panel" className="source-configuration fw-landing-panel fw-panel-enter" aria-label="Live device collection">
        <p className="fw-landing-desc">Connect read-only to a supported firewall to retrieve its running configuration, inspect it and save a reusable JSON snapshot.</p>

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
            <Suspense fallback={<LoadingState label="Loading collection tools…" />}>
              <LiveCollection vendor={activeCollectVendor} onCollected={onCollected} />
            </Suspense>
          </div>
        )}
      </section>
    )
  }

  return (
    <section key="migration" id="convert-config-panel" className="source-configuration fw-landing-panel fw-panel-enter" aria-label="Convert configuration">
      <p className="fw-landing-desc">Upload a source configuration to select a target platform, map interfaces and zones, and generate target CLI or JSON.</p>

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

      {browserRuntime && backendStartupState === 'starting' && !loading && <p className="fw-landing-desc" role="status">Starting local runtime… You can select a file now.</p>}
      {backendStartupState !== 'ready' && !(browserRuntime && backendStartupState === 'starting') && (
        <AlertBox tone={backendStartupState === 'failed' ? 'warn' : 'info'} title={backendStartupState === 'failed' ? 'Backend unavailable' : 'Starting local backend'}>
          <p>{backendStartupState === 'failed'
            ? (browserRuntime ? 'The local runtime failed. Retry to reload the application.' : 'Migration preparation needs a ready backend connection. Retry before selecting a source configuration.')
            : 'The migration workspace is ready. Source upload will be available when backend startup completes.'}</p>
          {backendStartupState === 'failed' && (
            <Button type="button" variant="secondary" onClick={onRetryBackend}>Retry backend connection</Button>
          )}
        </AlertBox>
      )}

      <FileUpload
        disabled={fileSelectionDisabled}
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
