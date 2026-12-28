import { lazy, Suspense, useEffect, type ReactNode } from 'react'
import type { ToolChatSnapshot } from '../chat/workspaceChatContext'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { LoadingState } from '../../components/common/LoadingState'
import { LinearProgress } from '../../components/common/LinearProgress'
import type { WorkspaceMode } from '../../components/layout/Sidebar'
import type { TsfSessionInfo } from '../tsf/types'
import type { SourcePreviewData, SourceVendor } from './types'
import { listConversionPairs } from '../conversion/conversionApi'
import { useConversion } from '../conversion/useConversion'

const SourceReport = lazy(() =>
  import('../report/SourceReport').then((m) => ({ default: m.SourceReport })),
)
const ConversionWorkspace = lazy(() =>
  import('../conversion/ConversionWorkspace').then((m) => ({ default: m.ConversionWorkspace })),
)
const TsfExplorer = lazy(() =>
  import('../tsf/TsfExplorer').then((m) => ({ default: m.TsfExplorer })),
)
const ConfigurationSanitizerPanel = lazy(() =>
  import('../sanitizer/ConfigurationSanitizerPanel').then((m) => ({ default: m.ConfigurationSanitizerPanel })),
)
const PortableCliPanel = lazy(() =>
  import('../portableCli/PortableCliPanel').then((m) => ({ default: m.PortableCliPanel })),
)
const QuickSearchModal = lazy(() =>
  import('../report/QuickSearchModal').then((m) => ({ default: m.QuickSearchModal })),
)
const ConfigChatWidget = lazy(() =>
  import('../chat/ConfigChatWidget').then((m) => ({ default: m.ConfigChatWidget })),
)
const BrowserChatNotice = lazy(() => import('../chat/BrowserChatNotice'))

export type WorkspaceRouterProps = {
  view: WorkspaceMode
  preview: SourcePreviewData | null
  previewId: string
  vendor: SourceVendor
  vendorDisplay: string
  filename: string
  tsfSession: TsfSessionInfo | null
  liveDeviceAccess: boolean
  canSearch: boolean
  searchOpen: boolean
  onCloseSearch: () => void
  chatOpen: boolean
  chatStarted?: boolean
  onChatStatusChange?: (status: 'idle' | 'processing' | 'unread') => void
  toolChatSnapshot?: ToolChatSnapshot | null
  onChatOpenChange: (open: boolean) => void
  excelProfile: 'fast' | 'full'
  onExcelProfileChange: (profile: 'fast' | 'full') => void
  exporting: boolean
  exportStatus: string
  onDismissExportStatus: () => void
  exportError: string | null
  onExport: () => void
  onViewChange: (view: WorkspaceMode) => void
  onOpenSanitized: (file: File) => void
  onOpenTsfConfiguration: (preview: SourcePreviewData) => void
  onReturnToTsf: () => void
  onSidebarSlotChange?: (slot: { content: ReactNode; widthPx?: number | null } | null) => void
}

export function WorkspaceRouter({
  view,
  preview,
  previewId,
  vendor,
  vendorDisplay,
  filename,
  tsfSession,
  liveDeviceAccess,
  canSearch,
  searchOpen,
  onCloseSearch,
  chatOpen,
  chatStarted,
  onChatStatusChange,
  toolChatSnapshot,
  onChatOpenChange,
  excelProfile,
  onExcelProfileChange,
  exporting,
  exportStatus,
  onDismissExportStatus,
  exportError,
  onExport,
  onViewChange,
  onOpenSanitized,
  onOpenTsfConfiguration,
  onReturnToTsf,
  onSidebarSlotChange,
}: WorkspaceRouterProps) {
  const conversion = useConversion({
    sourceVendor: preview?.vendor || '',
    sourceId: preview?.evidence_id ?? undefined,
    sourceDigest: preview?.source_digest,
    sourceName: preview?.source_evidence?.source_name,
    enabled: view === 'migration' && Boolean(preview?.source_evidence),
  })
  useEffect(() => {
    if (import.meta.env.VITE_BROWSER_RUNTIME === '1' && view === 'migration' && !preview) {
      void listConversionPairs().catch(() => {})
    }
  }, [view, preview])
  return (
    <>
      {!preview && !tsfSession && view === 'sanitize' && (
        <Suspense fallback={<LoadingState label="Loading configuration sanitizer…" />}>
          <div key="sanitizer" className="fw-panel-enter">
            <ConfigurationSanitizerPanel onOpenSanitized={onOpenSanitized} />
          </div>
        </Suspense>
      )}

      {!preview && !tsfSession && view === 'portable_cli' && (
        <Suspense fallback={<LoadingState label="Loading Portable CLI generator…" />}>
          <div key="portable-cli" className="fw-panel-enter">
            <PortableCliPanel />
          </div>
        </Suspense>
      )}

      {tsfSession && (
        <div hidden={Boolean(preview)}>
        <div className="workflow-panel">
          <Suspense fallback={<LoadingState label="Loading TSF Explorer…" />}>
            <TsfExplorer
              key={tsfSession.sessionId}
              session={tsfSession}
              active={!preview}
              onOpenConfiguration={onOpenTsfConfiguration}
              onSidebarSlotChange={onSidebarSlotChange}
            />
          </Suspense>
        </div>
        </div>
      )}

      {tsfSession && preview && (
        <div className="fw-landing-actions">
          <Button type="button" variant="secondary" autoFocus onClick={onReturnToTsf}>Return to TSF Explorer</Button>
        </div>
      )}

      {preview && view === 'migration' && (
        <div className="workflow-panel">
          {(vendor === 'fortigate' || vendor === 'palo_alto' || vendor === 'cisco_asa' || vendor === 'checkpoint') && preview.source_evidence ? (
            <Suspense fallback={<LoadingState label="Loading conversion workspace…" />}>
              <ConversionWorkspace
                key={previewId}
                conv={conversion}
              />
            </Suspense>
          ) : (
            <section className="source-configuration fw-landing-panel" aria-label="Convert configuration unavailable">
              <AlertBox tone="info" title={`Conversion is not available for ${vendorDisplay}`}>
                <p>
                  Configuration conversion currently supports FortiGate, Palo Alto PAN-OS, Cisco ASA, and Check Point source configurations. You can still inspect this configuration in Read Config.
                </p>
              </AlertBox>
              <div className="fw-landing-actions">
                <Button type="button" variant="secondary" onClick={() => onViewChange('report')}>
                  Inspect in Read Config
                </Button>
              </div>
            </section>
          )}
        </div>
      )}

      {preview && view === 'portable_cli' && (
        <div className="workflow-panel">
          {vendor === 'fortigate' && preview.source_evidence ? (
            <Suspense fallback={<LoadingState label="Loading Portable CLI generator…" />}>
              <PortableCliPanel
                key={previewId}
                vendor={vendor}
                sourceEvidence={preview.source_evidence}
                currentFilename={filename}
                onBack={() => onViewChange('report')}
              />
            </Suspense>
          ) : (
            <section className="source-configuration fw-landing-panel" aria-label="Portable CLI unavailable">
              <AlertBox tone="info" title={`Portable CLI is not available for ${vendorDisplay}`}>
                <p>
                  Mode 5 · Portable CLI currently supports FortiGate (.conf / .cfg / .txt) configurations only. You can inspect this configuration in Read Config or upload a FortiGate file after starting a new workspace.
                </p>
              </AlertBox>
              <div className="fw-landing-actions">
                <Button type="button" variant="secondary" onClick={() => onViewChange('report')}>
                  Inspect in Read Config
                </Button>
              </div>
            </section>
          )}
        </div>
      )}

      {preview && view !== 'migration' && view !== 'portable_cli' && (
        <div className="workflow-panel">
          <Suspense fallback={preview.acquisition === 'FMC backup (partial)'
            ? <LinearProgress value={null} label="Preparing report…" />
            : <LoadingState label="Loading configuration report…" />}>
            <SourceReport
              key={previewId}
              data={preview}
              initialSection="Overview"
              allowMigration={false}
              liveDeviceAccess={liveDeviceAccess}
              excelProfile={excelProfile}
              onExcelProfileChange={onExcelProfileChange}
              exporting={exporting}
              exportStatus={exportStatus}
              onDismissExportStatus={onDismissExportStatus}
              exportError={exportError}
              onExport={onExport}
              onOpenPortableCli={() => onViewChange('portable_cli')}
            />
          </Suspense>
        </div>
      )}

      {preview && canSearch && preview.source_evidence && searchOpen && (
        <Suspense fallback={null}>
          <QuickSearchModal
            open={searchOpen}
            onClose={onCloseSearch}
            vendor={vendor}
            sourceEvidence={preview.source_evidence}
          />
        </Suspense>
      )}

      {/* Keep the controller mounted while hidden; only context changes remount it. */}
      {(chatOpen || chatStarted) && (
        <Suspense fallback={null}>
          {import.meta.env.VITE_BROWSER_RUNTIME === '1' ? (
            <BrowserChatNotice open={chatOpen} onOpenChange={onChatOpenChange} />
          ) : <ConfigChatWidget
            key={view + ':' + (view === 'report' ? previewId : toolChatSnapshot?.revision ?? 'empty')}
            vendor={view === 'report' && preview ? vendorDisplay : 'firewall'}
            filename={view === 'report' && preview ? filename : ''}
            preview={view === 'report' ? preview ?? undefined : undefined}
            mode={view === 'report' && !preview ? 'general' : view}
            snapshot={toolChatSnapshot ?? undefined}
            open={chatOpen}
            onOpenChange={onChatOpenChange}
            onStatusChange={onChatStatusChange}
            hideFloatingTrigger
          />}
        </Suspense>
      )}
    </>
  )
}
