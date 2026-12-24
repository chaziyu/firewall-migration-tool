import { useEffect, useMemo, useRef, useState } from 'react'
import './CliDraftViewer.css'

/** Read-only, searchable CLI preview. Export actions must use the original text. */
export function CliDraftViewer({ text, label = 'CLI draft', startLine = 1 }: {
  text: string
  label?: string
  startLine?: number
}) {
  const [query, setQuery] = useState('')
  const [matchIndex, setMatchIndex] = useState(0)
  const hit = useRef<HTMLSpanElement>(null)
  const lines = useMemo(() => text.split('\n'), [text])
  const matches = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return needle ? lines.flatMap((line, index) => line.toLowerCase().includes(needle) ? [index] : []) : []
  }, [lines, query])
  const index = matches.length ? matchIndex % matches.length : 0
  const active = matches[index]
  useEffect(() => {
    if (active !== undefined) hit.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  }, [active, query])
  return (
    <>
      <div className="fw-cli-draft-toolbar">
        <input type="search" aria-label="Find in CLI" placeholder="Find in CLI…" value={query}
          onChange={event => { setQuery(event.target.value); setMatchIndex(0) }} />
        {query.trim() && <>
          <span role="status">{matches.length ? `${index + 1} / ${matches.length} matching lines` : 'No matching lines'}</span>
          <button type="button" className="secondary-button button-compact" disabled={!matches.length} aria-label="Previous matching line"
            onClick={() => setMatchIndex((index + matches.length - 1) % matches.length)}>Previous</button>
          <button type="button" className="secondary-button button-compact" disabled={!matches.length} aria-label="Next matching line"
            onClick={() => setMatchIndex((index + 1) % matches.length)}>Next</button>
        </>}
        <span className="fw-cli-draft-count">{lines.length.toLocaleString()} lines</span>
      </div>
      <div className="fw-cli-draft-viewport" data-workspace-viewport="fill" role="region" aria-label={label} tabIndex={0}>
        <pre className="fw-cli-draft-numbers" aria-hidden="true">{lines.map((_, i) => i + startLine).join('\n')}</pre>
        <pre className="fw-cli-draft-text"><code>{lines.map((line, i) => {
          const tone = /^\s*#/.test(line) ? 'fw-cli-draft-comment' : /^\s*(config|edit|set|unset|next|end)\b/.test(line) ? 'fw-cli-draft-command' : ''
          return <span key={i} ref={i === active ? hit : undefined} className={tone}>{i === active ? <mark>{line}</mark> : line}{i < lines.length - 1 ? '\n' : ''}</span>
        })}</code></pre>
      </div>
    </>
  )
}
