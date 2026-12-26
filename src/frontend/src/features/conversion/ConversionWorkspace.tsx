import { useState, type ReactNode } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { CliDraftViewer } from '../../components/common/CliDraftViewer'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { PropertyTable } from '../../components/common/PropertyTable'
import { StatusText } from '../../components/common/StatusText'
import { useInspectorDialog } from '../../components/common/useInspectorDialog'
import drawerStyles from '../../components/common/InspectorDrawer.module.css'
import { TabBar } from '../../components/templates/TabBar'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { SourcePreviewData } from '../source/types'
import '../report/ReportDetails.css'
import { ConversionResults } from './components/ConversionResults'
import { conversionLabel } from './presentation'
import { ExportControls } from './components/ExportControls'
import { MappingEditor } from './components/MappingEditor'
import { PairScopeSelector } from './components/PairScopeSelector'
import { useConversion } from './useConversion'
import styles from './ConversionWorkspace.module.css'

type Drawer = { kind: 'mappings' | 'findings' } | { kind: 'item'; key: string }

interface Props {
  preview: SourcePreviewData
  sourceEvidence: SourceEvidence
}

function ReviewDrawer({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const { mobile, resizing, dialogProps, resizeHandleProps } = useInspectorDialog({ onClose, defaultWidth: 480 })
  return <dialog {...dialogProps} aria-label={title} className={`report-details fw-inspector-drawer${mobile ? ' report-details-mobile' : ''}${resizing ? ' ' + drawerStyles.resizing : ''}`}>
    {resizeHandleProps && <button {...resizeHandleProps} className={drawerStyles.resizeHandle}/>}
    <div className="finding-inspector-header">
      <h3>{title}</h3>
      <Button data-close type="button" variant="secondary" size="compact" iconOnly aria-label="Close details" onClick={onClose}>×</Button>
    </div>
    <div className="finding-inspector-content">{children}</div>
  </dialog>
}

export function ConversionWorkspace({ preview, sourceEvidence }: Props) {
  const [tab, setTab] = useState('configuration')
  const [drawer, setDrawer] = useState<Drawer | null>(null)
  const conv = useConversion({
    sourceVendor: preview.vendor || '',
    sourceId: typeof sourceEvidence.evidence_id === 'string' ? sourceEvidence.evidence_id : undefined,
    sourceDigest: preview.source_digest,
    sourceName: sourceEvidence.source_name,
  })
  if (conv.pairsLoading) return <LoadingState label="Loading conversion targets…"/>
  const result = conv.result?.pair === conv.selectedPair && conv.result.scope === conv.scope ? conv.result : null
  const pending = result?.summary.pending_mappings ?? 0
  const selected = drawer?.kind === 'item' ? result?.items.find(item => item.key === drawer.key) : undefined
  const findings = result?.diagnostics ?? []
  const count = result?.summary.counts
  const reviewNeeded = !!(pending || count?.needs_input || count?.blocked || findings.length)
  return <section className={styles.workspace} aria-label="Convert Configuration">
    {!conv.pairs.length && !conv.error && <AlertBox compact>No supported conversion target for this configuration.</AlertBox>}
    <PairScopeSelector pairs={conv.pairs} selectedPair={conv.selectedPair} scope={conv.scope} busy={conv.busy}
      hasResult={Boolean(result)} onSelectPair={value => { setDrawer(null); conv.setSelectedPair(value) }}
      onSelectScope={conv.updateScope} onConvert={() => void conv.runConvert()}>
      {result && <>
        {result.mappings.length > 0 && <Button type="button" variant="secondary" size="compact" disabled={conv.busy} onClick={() => setDrawer({ kind: 'mappings' })}>
          Mappings{pending > 0 ? ` (${pending})` : ''}
        </Button>}
        <ExportControls output={result.output} exporting={conv.exporting} busy={conv.busy} onExport={conv.downloadExport}/>
      </>}
    </PairScopeSelector>
    {conv.error && <ErrorBanner message={conv.error}/>}
    {conv.busy && !result && <LoadingState label="Running conversion…"/>}
    {result && <>
      {(result.output.is_partial || reviewNeeded || result.status === 'blocked') && <AlertBox compact tone={reviewNeeded || result.status === 'blocked' ? 'warn' : 'info'}
        actions={reviewNeeded ? <Button size="compact" variant="text" onClick={() => setDrawer({ kind: 'findings' })}>Review findings</Button> : undefined}>
        {pending > 0 ? `${pending} mappings need review. ` : ''}
        {count?.blocked ? `${count.blocked} blocked items. ` : ''}
        {result.status === 'blocked' ? 'Conversion blocked.' : result.output.is_partial ? 'Partial configuration — review before applying.' : findings.length ? 'Conversion findings available.' : 'Review required.'}
      </AlertBox>}
      <TabBar tabs={[{ id: 'configuration', label: 'Configuration' }, { id: 'cli', label: 'CLI' }]}
        ariaLabel="Conversion results" activeId={tab} onChange={setTab}/>
      {tab === 'configuration' && <ConversionResults items={result.items} onSelect={item => setDrawer({ kind: 'item', key: item.key })}/>}
      {tab === 'cli' && <>
        {result.output.preview_truncated && <p className={styles.muted}>Showing first {result.output.preview_lines.length.toLocaleString()} of {result.output.command_count.toLocaleString()} commands. Export to obtain the complete configuration.</p>}
        {result.output.preview_lines.length ? <CliDraftViewer text={result.output.preview_lines.join('\n')} label={result.output.filename}/>
          : <p className={styles.muted}>No target commands available.</p>}
      </>}
      {drawer?.kind === 'mappings' && <ReviewDrawer title="Mappings" onClose={() => setDrawer(null)}>
        {conv.error && <ErrorBanner message={conv.error}/>}
        <MappingEditor mappings={result.mappings} busy={conv.busy} onApply={conv.updateMappings}/>
      </ReviewDrawer>}
      {drawer?.kind === 'findings' && <ReviewDrawer title="Conversion findings" onClose={() => setDrawer(null)}>
        <PropertyTable columns="single" items={[
          { label: 'Needs input', value: count?.needs_input ?? 0 },
          { label: 'Blocked', value: count?.blocked ?? 0 },
          { label: 'Excluded', value: count?.excluded ?? 0 },
        ]}/>
        {result.mappings.length > 0 && <Button size="compact" variant="secondary" onClick={() => setDrawer({ kind: 'mappings' })}>Review mappings</Button>}
        {findings.map((finding, index) => <section className="inspector-flat-section" key={index}>
          <StatusText tone={finding.severity === 'error' ? 'deny' : finding.severity === 'warning' ? 'warn' : 'muted'}>{conversionLabel(finding.severity)}</StatusText>
          <p>{finding.message}</p>
          {finding.source_name && <p className={styles.muted}>{finding.source_scope} {finding.source_name}</p>}
        </section>)}
        {!findings.length && <p>Review the status of individual configuration items for details.</p>}
      </ReviewDrawer>}
      {drawer?.kind === 'item' && selected && <ReviewDrawer title={selected.source_name} onClose={() => setDrawer(null)}>
        <PropertyTable columns="single" items={[
          { label: 'Status', value: conversionLabel(selected.status) },
          { label: 'Source scope', value: selected.source_scope || '—' },
          { label: 'Source type', value: conversionLabel(selected.source_kind || selected.family) },
          { label: 'Target', value: selected.target_name || '—' },
          { label: 'Target type', value: conversionLabel(selected.target_kind) || '—' },
          { label: 'Finding', value: selected.reason || '—' },
          { label: 'Dependencies', value: selected.dependencies.join('\n') || '—' },
        ]}/>
        {result.mappings.length > 0 && selected.status === 'needs_input' && <Button size="compact" variant="secondary" onClick={() => setDrawer({ kind: 'mappings' })}>Review mappings</Button>}
      </ReviewDrawer>}
    </>}
  </section>
}
