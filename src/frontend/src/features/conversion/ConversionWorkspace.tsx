import { useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Badge } from '../../components/common/Badge'
import { Button } from '../../components/common/Button'
import { CliDraftViewer } from '../../components/common/CliDraftViewer'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { TabBar } from '../../components/templates/TabBar'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import type { SourcePreviewData } from '../source/types'
import { ConversionResults } from './components/ConversionResults'
import { ExportControls } from './components/ExportControls'
import { MappingEditor } from './components/MappingEditor'
import { PairScopeSelector } from './components/PairScopeSelector'
import { useConversion } from './useConversion'
import styles from './ConversionWorkspace.module.css'

type ResultTab = 'items' | 'mappings' | 'preview' | 'diagnostics'

interface Props {
  preview: SourcePreviewData
  sourceEvidence: SourceEvidence
  sourceKey?: string
  onSwitchToReadConfig?: () => void
}

export function ConversionWorkspace({ preview, sourceEvidence, onSwitchToReadConfig }: Props) {
  const [tab, setTab] = useState<ResultTab>('items')
  const conv = useConversion({
    sourceVendor: preview.vendor || '',
    sourceId: typeof sourceEvidence.evidence_id === 'string' ? sourceEvidence.evidence_id : undefined,
    sourceDigest: preview.source_digest,
    sourceName: sourceEvidence.source_name,
  })

  if (conv.pairsLoading) {
    return <LoadingState label="Loading supported conversion targets…" />
  }

  const outsideCounts = Object.entries(conv.result?.summary.outside_scope_counts ?? {})

  return (
    <section className={styles.workspace} aria-label="Convert Configuration">
      <header className={styles.header}>
        <div>
          <h2 className={styles.title}>Convert Configuration</h2>
          <p className={styles.subtitle}>
            Offline conversion from existing source analysis. Unrelated unsupported configuration remains in Read Config.
          </p>
        </div>
        {onSwitchToReadConfig && (
          <Button type="button" variant="secondary" onClick={onSwitchToReadConfig}>
            Open Read Config
          </Button>
        )}
      </header>

      <PairScopeSelector
        pairs={conv.pairs}
        selectedPair={conv.selectedPair}
        scope={conv.scope}
        busy={conv.busy}
        onSelectPair={conv.setSelectedPair}
        onSelectScope={conv.updateScope}
        onConvert={conv.runConvert}
      />

      {conv.error && <ErrorBanner message={conv.error} />}

      {!conv.result && !conv.busy && (
        <AlertBox tone="info" title="Ready to convert">
          <p>Select a target firewall and scope, then choose Convert. Missing mappings can be edited directly after conversion.</p>
        </AlertBox>
      )}

      {conv.busy && !conv.result && <LoadingState label="Running offline conversion…" />}

      {conv.result && (
        <div className={styles.resultShell}>
          <div className={styles.summaryStrip}>
            <div className={styles.statCard}>
              <span className={styles.statLabel}>Status</span>
              <Badge>{conv.result.status}</Badge>
            </div>
            <div className={styles.statCard}>
              <span className={styles.statLabel}>Converted</span>
              <strong>{conv.result.summary.counts.converted ?? 0}</strong>
            </div>
            <div className={styles.statCard}>
              <span className={styles.statLabel}>Needs input</span>
              <strong>{conv.result.summary.counts.needs_input ?? 0}</strong>
            </div>
            <div className={styles.statCard}>
              <span className={styles.statLabel}>Blocked</span>
              <strong>{conv.result.summary.counts.blocked ?? 0}</strong>
            </div>
            <div className={styles.statCard}>
              <span className={styles.statLabel}>Excluded</span>
              <strong>{conv.result.summary.counts.excluded ?? 0}</strong>
            </div>
            <div className={styles.statCard}>
              <span className={styles.statLabel}>Revision</span>
              <strong>v{conv.result.revision}</strong>
            </div>
          </div>

          {outsideCounts.length > 0 && (
            <p className={styles.muted}>
              Outside selected scope (left in Read Config):{' '}
              {outsideCounts.map(([family, count]) => `${family} (${count})`).join(', ')}.
            </p>
          )}

          <ExportControls
            output={conv.result.output}
            exporting={conv.exporting}
            onExport={conv.downloadExport}
          />

          <TabBar
            tabs={[
              { id: 'items', label: `Items (${conv.result.items.length})` },
              { id: 'mappings', label: `Mappings (${conv.result.summary.pending_mappings} pending)` },
              { id: 'preview', label: `Preview (${conv.result.output.command_count} lines)` },
              { id: 'diagnostics', label: `Diagnostics (${conv.result.diagnostics.length})` },
            ]}
            activeId={tab}
            onChange={(id) => setTab(id as ResultTab)}
          />

          <div className={styles.tabPanel}>
            {tab === 'items' && <ConversionResults items={conv.result.items} />}
            {tab === 'mappings' && (
              <MappingEditor
                mappings={conv.result.mappings}
                busy={conv.busy}
                onApply={conv.updateMappings}
              />
            )}
            {tab === 'preview' && (
              <CliDraftViewer
                text={conv.result.output.preview_lines.join('\n')}
                label={conv.result.output.filename}
              />
            )}
            {tab === 'diagnostics' && (
              <div className={styles.sectionStack}>
                {conv.result.diagnostics.length === 0 ? (
                  <p className={styles.muted}>No diagnostics reported.</p>
                ) : (
                  conv.result.diagnostics.map((d, i) => (
                    <div key={`${d.code}-${i}`} className={styles.diagRow}>
                      <Badge>{d.severity}</Badge>
                      <strong>{d.code}</strong>
                      <span>{d.message}</span>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  )
}
