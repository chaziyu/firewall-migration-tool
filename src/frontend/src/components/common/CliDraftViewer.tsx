import { useEffect, useMemo, useState } from 'react'
import { useVirtualRows } from './useVirtualRows'
import './CliDraftViewer.css'

/** Read-only, searchable CLI preview. Downloads use the retained original output. */
export function CliDraftViewer({ text, lines: suppliedLines, label = 'CLI draft', startLine = 1 }: {
  text?: string
  lines?: string[]
  label?: string
  startLine?: number
}) {
  const [query, setQuery] = useState('')
  const [matchIndex, setMatchIndex] = useState(0)
  const lines = useMemo(() => suppliedLines ?? (text ?? '').split('\n'), [suppliedLines, text])
  const matches = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return needle ? lines.flatMap((line, index) => line.toLowerCase().includes(needle) ? [index] : []) : []
  }, [lines, query])
  const index = matches.length ? matchIndex % matches.length : 0
  const active = matches[index]
  const { wrapRef, onScroll, visibleRows, startIndex, topSpacerHeight, bottomSpacerHeight } =
    useVirtualRows(lines, 18, 300, 20, lines)
  useEffect(() => {
    const viewport = wrapRef.current
    if (viewport && active !== undefined) {
      const top = active * 18 + 10
      if (top < viewport.scrollTop || top + 18 > viewport.scrollTop + viewport.clientHeight)
        viewport.scrollTop = Math.max(0, top - viewport.clientHeight / 2)
    }
  }, [active, query, wrapRef])
  return <>
    <div className="fw-cli-draft-toolbar">
      <input type="search" aria-label="Find in CLI" placeholder="Find in CLI…" value={query}
        onChange={event => { setQuery(event.target.value); setMatchIndex(0) }}/>
      {query.trim() && <>
        <span role="status">{matches.length ? `${index + 1} / ${matches.length} matching lines` : 'No matching lines'}</span>
        <button type="button" className="secondary-button button-compact" disabled={!matches.length} aria-label="Previous matching line"
          onClick={() => setMatchIndex((index + matches.length - 1) % matches.length)}>Previous</button>
        <button type="button" className="secondary-button button-compact" disabled={!matches.length} aria-label="Next matching line"
          onClick={() => setMatchIndex((index + 1) % matches.length)}>Next</button>
      </>}
      <span className="fw-cli-draft-count">{lines.length.toLocaleString()} lines</span>
    </div>
    <div ref={wrapRef} onScroll={onScroll} className="fw-cli-draft-viewport" data-workspace-viewport="fill" role="region" aria-label={label} tabIndex={0}>
      <div className="fw-cli-draft-lines">
        <div aria-hidden="true" style={{ height: topSpacerHeight }}/>
        {visibleRows.map((line, offset) => {
          const i = startIndex + offset
          const tone = /^\s*#/.test(line) ? 'fw-cli-draft-comment' : /^\s*(config|edit|set|unset|next|end)\b/.test(line) ? 'fw-cli-draft-command' : ''
          return <div className="fw-cli-draft-line" key={i}>
            <span className="fw-cli-draft-number" aria-hidden="true">{i + startLine}</span>
            <code className={tone}>{i === active ? <mark>{line}</mark> : line || ' '}</code>
          </div>
        })}
        <div aria-hidden="true" style={{ height: bottomSpacerHeight }}/>
      </div>
    </div>
  </>
}
