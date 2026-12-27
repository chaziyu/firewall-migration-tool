import { useEffect, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { CliDraftViewer } from '../../components/common/CliDraftViewer'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { StatusText } from '../../components/common/StatusText'
import { LoadingState } from '../../components/common/LoadingState'
import { TabBar } from '../../components/templates/TabBar'
import { ConversionResults } from './components/ConversionResults'
import { ExportControls } from './components/ExportControls'
import { TargetSelector } from './components/TargetSelector'
import { getConversionCli } from './conversionApi'
import type { ConversionController } from './useConversion'
import styles from './ConversionWorkspace.module.css'

export function ConversionWorkspace({ conv }: { conv: ConversionController }) {
  const [tab, setTab] = useState('configuration')
  const [draftState, setDraftState] = useState<{ id: string; values: Record<string, unknown> }>({ id: '', values: {} })
  const [cli, setCli] = useState<{ id: string; revision: number; commands: string[] } | null>(null)
  const [cliError, setCliError] = useState<string | null>(null)
  const id = conv.result?.conversion_id
  const draft = draftState.id === id ? draftState.values : {}
  const revision = conv.result?.revision
  const onOutputError = conv.onOutputError
  useEffect(() => {
    if (tab !== 'cli' || !id || !revision || (cli?.id === id && cli.revision === revision)) return
    let active = true
    getConversionCli(id, revision).then(data => {
      if (!active) return
      if (data.conversion_id !== id || data.revision !== revision) {
        setCliError('CLI output no longer matches this conversion.')
        return
      }
      setCliError(null)
      setCli({ id, revision, commands: data.commands })
    }).catch(err => {
      if (active) {
        setCliError(err instanceof Error ? err.message : 'Unable to load CLI.')
        onOutputError(err, 'Unable to load CLI.')
      }
    })
    return () => { active = false }
  }, [tab, id, revision, cli?.id, cli?.revision, onOutputError])

  if (conv.pairsLoading) return <LoadingState label="Loading conversion targets…"/>
  const result = conv.result
  const counts = result?.summary.counts
  const summary = result && counts ? [
    [counts.converted, 'converted'],
    [counts.blocked, 'blocked'],
    [counts.needs_input, 'need input'],
    [counts.excluded, 'excluded'],
    [result.summary.pending_mappings, 'unresolved mappings'],
  ] as const : []
  return <section className={styles.workspace} aria-label="Convert Configuration">
    <div className={styles.toolbar}>
      <div className={styles.target}>
        <TargetSelector pairs={conv.pairs} selected={conv.selectedPair}
          onSelect={pair => { setDraftState({ id: '', values: {} }); setTab('configuration'); setCliError(null); conv.setSelectedPair(pair) }}/>
      </div>
      {result && <div className={styles.summary} aria-label="Conversion summary">
        <StatusText tone={result.status === 'blocked' ? 'deny' : result.output.is_partial ? 'warn' : 'neutral'}>
          {result.status === 'blocked' ? 'Blocked' : result.status === 'needs_input' ? 'Needs input' : result.status === 'no_changes' ? 'No changes' : result.output.is_partial ? 'Partial' : 'Complete'}
        </StatusText>
        {summary.filter(([count]) => count > 0).map(([count, label]) =>
          <span key={label}>{count.toLocaleString()} {label}</span>)}
      </div>}
      {result && <div className={styles.actions}>
        <ExportControls output={result.output} exporting={conv.exporting} busy={conv.busy} onExport={conv.downloadExport}/>
      </div>}
    </div>
    {!conv.pairs.length && !conv.error && <AlertBox compact>No supported conversion target for this configuration.</AlertBox>}
    {conv.error && <div className={styles.toolbar}><ErrorBanner message={conv.error}/>
      {!result && <Button type="button" size="compact" onClick={conv.retry}>Retry</Button>}</div>}
    {conv.busy && !result && <LoadingState label="Running conversion…"/>}
    {result && <>
      <TabBar tabs={[{ id: 'configuration', label: 'Configuration' }, { id: 'cli', label: 'CLI' }]}
        ariaLabel="Conversion results" activeId={tab} onChange={setTab}/>
      {tab === 'configuration' && <ConversionResults key={result.conversion_id}
        items={result.items} mappings={result.mappings} diagnostics={result.diagnostics}
        busy={conv.busy} draft={draft} onDraftChange={values => setDraftState({ id: result.conversion_id, values })} onApply={conv.updateMappings}/>}
      {tab === 'cli' && (cli && cli.id === id && cli.revision === revision
        ? cli.commands.length ? <CliDraftViewer lines={cli.commands} label={result.output.filename}/> : <p className={styles.muted}>No target commands available.</p>
        : cliError ? <ErrorBanner message={cliError}/> : <LoadingState label="Loading retained CLI…"/>)}
    </>}
  </section>
}
