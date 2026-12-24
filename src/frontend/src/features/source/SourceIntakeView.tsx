import { lazy, Suspense, useId, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LinearProgress } from '../../components/common/LinearProgress'
import { LoadingState } from '../../components/common/LoadingState'
import type { WorkspaceMode } from '../../components/layout/Sidebar'
import { UNIFIED_PAIR_CATALOG } from '../migration/adapters/contracts'
import { getDesktopApi } from '../../platform/desktop/bridge'
import { acceptsReadSourceFile, detectUploadKind, readSourceVendor, type ReadSourceChoice } from './autoDetect'
import { CHECKPOINT_BACKUP_MAX_BYTES } from './checkpointBackupApi'
import { FileUpload } from './FileUpload'
import { FmcBackupSelection, type FmcSelectionState } from './FmcBackupSelection'
import { FMC_BACKUP_MAX_BYTES, type FmcBackupCatalog } from './fmcBackupApi'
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
  offlineBackupEnabled?: boolean
  checkpointBackupMaxBytes?: number
  fmcBackupMaxBytes?: number
  collectVendors: SourceVendorOption[] | null
  collectVendorsError: string | null
  activeCollectVendor: SourceVendorOption | undefined
  onSelectCollectVendor: (vendorId: SourceVendor) => void
  onCollected: (result: CollectionResult) => void
  onSelectFile: (file: File | null, openMigration?: boolean, checkpointBackup?: boolean, sourceVendor?: SourceVendor) => void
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
  offlineBackupEnabled = liveDeviceAccess,
  checkpointBackupMaxBytes,
  fmcBackupMaxBytes,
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
  const [sourceChoice, setSourceChoice] = useState<ReadSourceChoice>('auto')
  const [checkpointBackup, setCheckpointBackup] = useState(true)
  const sourceGroup = useId()
  const checkpointGroup = useId()
  const browserRuntime = import.meta.env.VITE_BROWSER_RUNTIME === '1'
  const fmcEnabled = offlineBackupEnabled
  const nativeFmcAvailable = offlineBackupEnabled && Boolean(getDesktopApi()?.open_fmc_backup && onOpenNativeBackup)
  const checkpointEnabled = offlineBackupEnabled
  const fmcLimit = fmcBackupMaxBytes ?? FMC_BACKUP_MAX_BYTES
  const cpLimit = checkpointBackupMaxBytes ?? Math.min(CHECKPOINT_BACKUP_MAX_BYTES, maxConfigUploadBytes)
  const tsfLimit = tsfMaxZipMb * 1024 * 1024
  const fileSelectionDisabled = browserRuntime ? backendStartupState === 'failed' : backendStartupState !== 'ready'
  const fortigatePairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'fortigate')
  const paloAltoPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'palo_alto')
  const ciscoAsaPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'cisco_asa')
  const checkpointPairs = UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === 'checkpoint')

  const choices: { id: ReadSourceChoice; label: string; formats: string; accept?: string; logo?: string }[] = [
    { id: 'auto', label: 'Auto Detect', formats: 'All supported formats' },
    { id: 'fortigate', label: 'FortiGate', formats: '.conf · .cfg · .txt', accept: '.conf,.cfg,.txt,.json', logo: fortigateLogo },
    { id: 'palo_alto', label: 'PAN-OS', formats: '.xml', accept: '.xml,.json', logo: panOsLogo },
    { id: 'checkpoint', label: 'Check Point', formats: checkpointEnabled ? 'Config · Native backup' : 'initial · .json · .txt · .cfg', logo: checkpointLogo },
    { id: 'cisco_asa', label: 'Cisco ASA', formats: '.cfg · .txt · .conf', accept: '.cfg,.txt,.conf,.json', logo: ciscoAsaLogo },
    { id: 'juniper_srx', label: 'Juniper SRX', formats: '.set · .txt · .conf', accept: '.set,.txt,.conf,.json', logo: juniperLogo },
    ...(fmcEnabled ? [{ id: 'fmc_backup' as const, label: 'Cisco FMC', formats: '.tar (experimental)', accept: '.tar' }] : []),
    ...(!browserRuntime ? [{ id: 'tsf' as const, label: 'PA TSF', formats: '.zip · .tgz · .tar.gz', accept: '.zip,.tgz,.tar.gz', logo: panOsLogo }] : []),
  ]
  const choice = choices.find(item => item.id === sourceChoice) ?? choices[0]
  const cpNative = choice.id === 'checkpoint' && checkpointEnabled && checkpointBackup
  const selectedLimit = choice.id === 'fmc_backup' ? fmcLimit : choice.id === 'tsf' ? tsfLimit
    : cpNative ? cpLimit : maxConfigUploadBytes
  const accept = cpNative ? '.zip,.tgz,.tar.gz' : choice.accept
  const sourceTitle = choice.id === 'auto' ? 'Drop a config file or backup archive here'
    : choice.id === 'fmc_backup' ? 'Drop FMC backup archive here'
    : choice.id === 'tsf' ? 'Drop PAN-OS technical support archive here'
    : cpNative ? 'Drop a Check Point native backup here' : 'Drop ' + choice.label + ' configuration here'
  const sourceHelp = choice.id === 'auto'
    ? `Auto-detects vendor · Configs up to ${maxUploadMb} MiB${browserRuntime ? '' : ` · TSF up to ${tsfMaxZipMb} MiB`}${checkpointEnabled ? ` · Check Point up to ${Math.floor(cpLimit / 1024 ** 2)} MiB` : ''}${fmcEnabled ? ` · FMC TAR up to ${fmcLimit / 1024 ** 3} GiB` : ''}`
    : choice.id === 'fmc_backup' ? `.tar · Up to ${fmcLimit / 1024 ** 3} GiB`
    : cpNative ? `.zip · .tgz · .tar.gz · Up to ${Math.floor(selectedLimit / 1024 ** 2)} MiB`
    : `${choice.id === 'checkpoint' ? 'initial · .json · .txt · .cfg' : choice.formats} · Up to ${Math.floor(selectedLimit / 1024 ** 2)} MiB`
  function changeSource(next: ReadSourceChoice) {
    if (next === sourceChoice) return
    onSelectFile(null, false)
    setSourceChoice(next)
    setCheckpointBackup(next === 'checkpoint')
  }
  function changeCheckpointMode(native: boolean) {
    if (native === checkpointBackup) return
    onSelectFile(null, false)
    setCheckpointBackup(native)
  }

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
            onBrowse={nativeFmcAvailable ? onOpenNativeBackup : undefined} accept=".tar"
            validateFile={selected => acceptsReadSourceFile('fmc_backup', selected.name) ? null : 'Choose an FMC .tar backup.'}
            maxBytes={fmcLimit}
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
        <p className="fw-landing-desc">{browserRuntime ? 'Inspect and audit firewall configurations or backup archives locally.' : 'Inspect and audit firewall configurations or archives.'}</p>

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

        <fieldset className="fw-supported-strip fw-read-source-options" disabled={loading || fileSelectionDisabled}>
          <legend className="fw-supported-label">1. Select configuration source</legend>
          <div className="fw-supported-chips">
            {choices.map(item => (
              <label key={item.id} className="fw-supported-chip fw-source-choice">
                <input className="visually-hidden" type="radio" name={sourceGroup} value={item.id}
                  checked={choice.id === item.id} onChange={() => changeSource(item.id)} />
                {item.logo && <img src={item.logo} alt="" className="fw-supported-chip-logo" />}
                <strong>{item.label}</strong><code>{item.formats}</code>
              </label>
            ))}
          </div>
        </fieldset>
        {choice.id === 'checkpoint' && checkpointEnabled && <fieldset className="fw-checkpoint-source-options" disabled={loading || fileSelectionDisabled}>
          <legend className="visually-hidden">Check Point source type</legend>
          <label><input type="radio" name={checkpointGroup} checked={cpNative} onChange={() => changeCheckpointMode(true)} /> Native backup</label>
          <label><input type="radio" name={checkpointGroup} checked={!cpNative} onChange={() => changeCheckpointMode(false)} /> Configuration export</label>
        </fieldset>}
        <span className="fw-supported-label">2. {choice.id === 'fmc_backup' ? 'Open backup' : 'Upload file'}</span>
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
        {!nativeArchiveName && <FileUpload
          key={choice.id + ':' + String(cpNative)}
          // Safari on iPadOS may disable proprietary extensions in the native picker.
          // Keep the existing filename, size and content checks after selection.
          accept={browserRuntime ? undefined : accept}
          disabled={fileSelectionDisabled || loading}
          browserPicker
          onBrowse={choice.id === 'fmc_backup' && nativeFmcAvailable ? onOpenNativeBackup : undefined}
          validateFile={selected => browserRuntime && detectUploadKind(selected.name) === 'tsf' && !checkpointEnabled
            ? 'Select Check Point native backup or use Local / Desktop for TSF.'
            : acceptsReadSourceFile(choice.id, selected.name, cpNative) ? null
            : 'This file does not match ' + choice.label + '. Select a supported format or use Auto Detect.'}
          maxBytes={selectedLimit}
          maxBytesForFile={choice.id === 'auto' ? selected =>
            detectUploadKind(selected.name) === 'fmc_backup' && fmcEnabled ? fmcLimit
              : detectUploadKind(selected.name) === 'tsf' ? Math.max(tsfLimit, checkpointEnabled ? cpLimit : 0) : maxConfigUploadBytes : undefined}
          file={file}
          onChange={nextFile => onSelectFile(nextFile, false, cpNative, readSourceVendor(choice.id))}
          title={sourceTitle}
          helpText={sourceHelp}
        >
          {loading ? (
            tsfProgress?.indeterminate ? (
              <><LoadingState label={tsfProgress.message} />
                {(browserRuntime || detectUploadKind(file?.name ?? '') === 'fmc_backup') && <Button type="button" variant="secondary" onClick={onCancelArchive}>Cancel</Button>}</>
            ) : tsfProgress ? (
              <><LinearProgress value={tsfProgress.progress} label="Archive processing" detail={tsfProgress.message} />
                {(browserRuntime || detectUploadKind(file?.name ?? '') === 'fmc_backup') && <Button type="button" variant="secondary" onClick={onCancelArchive}>Cancel</Button>}</>
            ) : (
              <LoadingState label={cpNative ? 'Reading Check Point backup…' : detectUploadKind(file?.name ?? '') === 'fmc_backup' ? 'Processing FMC backup archive…' : 'Detecting vendor and preparing configuration inventory…'} />
            )
          ) : error ? (
            <>
              <ErrorBanner message={error} />
              <Button type="button" className="text-button" onClick={onRetry}>Retry</Button>
            </>
          ) : null}
        </FileUpload>}

        {!file && !nativeArchiveName && error && <ErrorBanner message={error} />}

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
