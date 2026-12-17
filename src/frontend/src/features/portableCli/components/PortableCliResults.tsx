import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { Button } from '../../../components/common/Button'
import { CollapsibleSection } from '../../../components/common/CollapsibleSection'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { FilterToolbar, MetricGrid, TabBar } from '../../../components/templates'
import type { PortableCliResponse, PortableCliSkippedSecret } from '../../source/types'
import { riskBadgeProps, type OutputTab } from '../hooks/usePortableCli'
import styles from '../PortableCliPanel.module.css'

const SECRET_COLUMNS: DataTableColumn<PortableCliSkippedSecret>[] = [
  { key: 'vdom', label: 'VDOM / Scope', widthPx: 130, cellText: (row) => row.vdom || 'root' },
  { key: 'section', label: 'Section', widthPx: 260, mono: true, cellText: (row) => row.section },
  { key: 'object_name', label: 'Object', widthPx: 220, mono: true, cellText: (row) => row.object_name || '—' },
  { key: 'key', label: 'Secret Field', widthPx: 180, mono: true, cellText: (row) => row.key },
]

interface PortableCliResultsProps {
  result: PortableCliResponse
  activeTab: OutputTab
  onTabChange: (tab: OutputTab) => void
  onCopy: (label: string, text: string) => void
  onDownload: () => void
}

function CliPreview({ cli, label, onCopy }: { cli: string; label: string; onCopy: () => void }) {
  const [query, setQuery] = useState('')
  const [selectedMatch, setSelectedMatch] = useState(0)
  const hitRef = useRef<HTMLElement>(null)
  const lines = useMemo(() => cli.split('\n'), [cli])
  const hits = useMemo(() => {
    const needle = query.trim().toLowerCase()
    if (!needle) return []
    return lines.flatMap((line, index) => line.toLowerCase().includes(needle) ? [index] : [])
  }, [lines, query])
  const activeLine = hits[selectedMatch]
  useEffect(() => {
    if (activeLine !== undefined) hitRef.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  }, [activeLine, query])
  const lineNumbers = useMemo(() => lines.map((_, index) => index + 1).join('\n'), [lines])

  return (
    <>
      <FilterToolbar query={query} onQueryChange={(value) => { setQuery(value); setSelectedMatch(0) }} placeholder="Find in CLI…"
        actions={<>
          {query.trim() && <>
            <span className={styles.note} role="status">{hits.length ? `${selectedMatch + 1} / ${hits.length} matching lines` : 'No matching lines'}</span>
            <Button type="button" variant="secondary" size="compact" disabled={!hits.length} aria-label="Previous matching line" onClick={() => setSelectedMatch((index) => (index + hits.length - 1) % hits.length)}>↑</Button>
            <Button type="button" variant="secondary" size="compact" disabled={!hits.length} aria-label="Next matching line" onClick={() => setSelectedMatch((index) => (index + 1) % hits.length)}>↓</Button>
          </>}
          <Button type="button" variant="secondary" size="compact" onClick={onCopy}>Copy {label}</Button>
        </>} />
      <div className={styles.codePreview} role="region" aria-label={`${label} CLI preview`} tabIndex={0}>
        <pre className={styles.lineNumbers} aria-hidden="true">{lineNumbers}</pre>
        <pre className={styles.cliText}>{activeLine === undefined ? cli : <>
          {activeLine > 0 && lines.slice(0, activeLine).join('\n') + '\n'}
          <mark ref={hitRef}>{lines[activeLine]}</mark>
          {activeLine < lines.length - 1 && '\n' + lines.slice(activeLine + 1).join('\n')}
        </>}</pre>
      </div>
    </>
  )
}

export function PortableCliResults({ result, activeTab, onTabChange, onCopy, onDownload }: PortableCliResultsProps) {
  const id = useId()
  const [categoryId, setCategoryId] = useState(result.blocks[0]?.id ?? '')
  const [secretQuery, setSecretQuery] = useState('')
  const block = result.blocks.find((item) => item.id === categoryId) ?? result.blocks[0]
  const risk = block ? riskBadgeProps(block.risk) : null
  const filteredSecrets = useMemo(() => {
    const needle = secretQuery.trim().toLowerCase()
    return needle ? result.skipped_secrets.filter((row) => [row.vdom || 'root', row.section, row.object_name, row.key].some((value) => value.toLowerCase().includes(needle))) : result.skipped_secrets
  }, [result.skipped_secrets, secretQuery])

  return (
    <section className={styles.results} aria-label="Portable CLI output">
      <div className={styles.actionsRow}>
        <div className={styles.selectionSummary} role="status">
          <strong className={result.warnings.length ? styles.warn : styles.allow}>{result.warnings.length ? 'CLI generated · Review warnings' : 'CLI generated'}</strong>
          <small>Verify target interfaces, dependencies and firmware before applying.</small>
        </div>
        <Button type="button" variant="primary" size="compact" disabled={!result.combined_cli} onClick={() => onCopy('All CLI', result.combined_cli)}>Copy All CLI</Button>
        <Button type="button" variant="secondary" size="compact" disabled={!result.combined_cli} onClick={onDownload}>Download CLI</Button>
      </div>
      {result.warnings.length > 0 && (
        <CollapsibleSection title="Review target compatibility before applying" meta={`${result.warnings.length} warning(s)`}>
          <ul className={styles.warnings}>{result.warnings.map((warning, index) => <li key={index}>{warning}</li>)}</ul>
        </CollapsibleSection>
      )}
      <MetricGrid columns={4} items={[
        { id: 'categories', label: 'Categories', value: result.blocks.length },
        { id: 'entries', label: 'Entries', value: result.blocks.reduce((sum, item) => sum + item.entry_count, 0).toLocaleString() },
        { id: 'lines', label: 'CLI lines', value: result.combined_line_count.toLocaleString() },
        { id: 'secrets', label: 'Guarded secrets', value: result.skipped_secrets.length.toLocaleString() },
      ]} />
      <TabBar ariaLabel="Portable CLI views" activeId={activeTab} onChange={(value) => onTabChange(value as OutputTab)} tabs={[
        { id: 'parts', label: 'By Category', count: result.blocks.length, domId: `${id}-parts`, ariaControls: `${id}-output` },
        { id: 'combined', label: 'Combined CLI', domId: `${id}-combined`, ariaControls: `${id}-output` },
        { id: 'secrets', label: 'Guarded Secrets', count: result.skipped_secrets.length, domId: `${id}-secrets`, ariaControls: `${id}-output` },
      ]} />
      <div className={styles.output} id={`${id}-output`} role="tabpanel" aria-labelledby={`${id}-${activeTab}`}>
        {activeTab === 'parts' ? block ? (
          <>
            <TabBar compact selectionMode="filter" ariaLabel="Generated categories" activeId={block.id} onChange={setCategoryId} tabs={result.blocks.map((item) => ({ id: item.id, label: item.label }))} />
            <div className={styles.actionsRow}>
              <span className={styles.note}>{block.entry_count.toLocaleString()} entries · {block.line_count.toLocaleString()} lines{block.secret_count > 0 ? ` · ${block.secret_count} secret(s) guarded` : ''}</span>
              {risk && <span className={styles[risk.variant]}>{risk.text}</span>}
            </div>
            <CliPreview key={block.id} cli={block.cli_text} label="category" onCopy={() => onCopy(block.label, block.cli_text)} />
          </>
        ) : <p className={styles.note}>No matching configuration blocks found for the selected categories.</p>
        : activeTab === 'combined' ? result.combined_cli ? (
          <>
            <p className={styles.note}>Combined output in generation dependency order.</p>
            <CliPreview key="combined" cli={result.combined_cli} label="combined CLI" onCopy={() => onCopy('All CLI', result.combined_cli)} />
          </>
        ) : <p className={styles.note}>No CLI commands generated for the selected categories.</p>
        : result.skipped_secrets.length === 0 ? (
          <p className={styles.note}>No guarded secret fields were reported in the selected sections. Review output before use.</p>
        ) : (
          <>
            <p className={styles.note}>Fields requiring review or manual configuration. Original secret values are not displayed.</p>
            <FilterToolbar query={secretQuery} onQueryChange={setSecretQuery} placeholder="Search guarded fields…" />
            <DataTable columns={SECRET_COLUMNS} rows={filteredSecrets} totalCount={result.skipped_secrets.length}
              rowKey={(row, index) => `${row.vdom}:${row.section}:${row.object_name}:${row.key}:${index}`}
              resetKey={secretQuery} resizable wrapClassName={styles.secretTable} ariaLabel="Guarded secret fields" emptyMessage="No matching guarded fields." />
          </>
        )}
      </div>
    </section>
  )
}
