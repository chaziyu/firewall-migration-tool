import { Fragment, type ReactNode } from 'react'

function renderInlineMarkdown(line: string): ReactNode[] {
  const tokens = line.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*)/g)
  return tokens.map((token, idx) => {
    if (token.startsWith('`') && token.endsWith('`') && token.length >= 2) {
      return <code key={idx}>{token.slice(1, -1)}</code>
    }
    if (token.startsWith('**') && token.endsWith('**') && token.length >= 4) {
      return <strong key={idx}>{token.slice(2, -2)}</strong>
    }
    if (token.startsWith('*') && token.endsWith('*') && token.length >= 2) {
      return <em key={idx}>{token.slice(1, -1)}</em>
    }
    return <Fragment key={idx}>{token}</Fragment>
  })
}

type TableAlignment = 'left' | 'center' | 'right' | undefined

// Split only unescaped pipes; optional outer pipes do not create empty cells.
function splitTableRow(line: string): string[] | null {
  const value = line.trim()
  const cells: string[] = []
  let cell = ''
  let separators = 0
  let trailingPipe = false
  for (let i = 0; i < value.length; i++) {
    const char = value[i]
    if (char === '\\' && (value[i + 1] === '|' || value[i + 1] === '\\')) {
      cell += value[++i]
      trailingPipe = false
    } else if (char === '|') {
      if (i !== 0) cells.push(cell.trim())
      cell = ''
      separators++
      trailingPipe = true
    } else {
      cell += char
      trailingPipe = false
    }
  }
  if (!separators) return null
  if (!trailingPipe) cells.push(cell.trim())
  return cells
}

function tableAlignment(cell: string): TableAlignment {
  if (cell.startsWith(':') && cell.endsWith(':')) return 'center'
  if (cell.endsWith(':')) return 'right'
  if (cell.startsWith(':')) return 'left'
  return undefined
}

function renderTable(headers: string[], alignments: TableAlignment[], rows: string[][], key: number): ReactNode {
  return <div key={key} className="fw-chat-table" role="region" aria-label="Response table" tabIndex={0}>
    <table>
      <thead><tr>{headers.map((cell, i) =>
        <th key={i} scope="col" style={{ textAlign: alignments[i] }}>{renderInlineMarkdown(cell)}</th>)}</tr></thead>
      <tbody>{rows.map((row, r) => <tr key={r}>{headers.map((_, c) =>
        <td key={c} style={{ textAlign: alignments[c] }}>{renderInlineMarkdown(row[c] ?? '')}</td>)}</tr>)}</tbody>
    </table>
  </div>
}

type ListItem = { text: string; children: ListBlock[] }
type ListBlock = { kind: 'ul' | 'ol'; indent: number; items: ListItem[] }

function renderList(list: ListBlock, key: string): ReactNode {
  const Tag = list.kind
  return <Tag key={key}>{list.items.map((item, i) =>
    <li key={i}>{renderInlineMarkdown(item.text)}{item.children.map((child, j) => renderList(child, String(j)))}</li>
  )}</Tag>
}

export function renderMarkdownBlocks(raw: string): ReactNode[] {
  if (!raw) return []
  const nodes: ReactNode[] = []
  const lines = raw.split(/\r?\n/)
  let para: string[] = []
  let list: ListBlock | null = null
  let stack: ListBlock[] = []
  let keyIdx = 0

  function flushPara() {
    if (!para.length) return
    nodes.push(<p key={keyIdx++}>{para.map((line, i) => <Fragment key={i}>
      {i > 0 && <br />}{renderInlineMarkdown(line)}
    </Fragment>)}</p>)
    para = []
  }

  function flushList() {
    if (list) nodes.push(renderList(list, String(keyIdx++)))
    list = null
    stack = []
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]
    const trimmed = line.trim()
    // Keep code literal; never interpret model output as HTML.
    if (/^ {0,3}\x60{3,}/.test(line)) {
      flushPara(); flushList()
      const fence = line.match(/^ {0,3}(\x60{3,})/)![1].length
      const code: string[] = []
      while (++i < lines.length) {
        const end = lines[i].trim()
        if (/^\x60+$/.test(end) && end.length >= fence) break
        code.push(lines[i])
      }
      nodes.push(<pre key={keyIdx++}><code>{code.join('\n')}</code></pre>)
      continue
    }
    if (!trimmed) { flushPara(); flushList(); continue }
    // Some inference gateways return escaped headings. Normalize only this
    // block-level artifact, not arbitrary escaped content.
    const heading = trimmed.match(/^\\{0,2}(#{1,6})\s+(.+)$/)
    if (heading) {
      flushPara(); flushList()
      const Tag = heading[1].length <= 2 ? 'h3' : heading[1].length <= 4 ? 'h4' : 'h5'
      nodes.push(<Tag key={keyIdx++}>{renderInlineMarkdown(heading[2].replace(/\s+#+$/, ''))}</Tag>)
      continue
    }
    if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      flushPara(); flushList()
      nodes.push(<hr key={keyIdx++} />)
      continue
    }
    // A matching delimiter row distinguishes tables from ordinary pipe text.
    const headers = splitTableRow(line)
    const delimiters = i + 1 < lines.length ? splitTableRow(lines[i + 1]) : null
    if (headers?.length && delimiters?.length === headers.length &&
        delimiters.every(cell => /^:?-+:?$/.test(cell))) {
      flushPara(); flushList()
      const rows: string[][] = []
      i++
      while (i + 1 < lines.length) {
        const next = lines[i + 1]
        if (/^\s*(?:\x60{3,}|\\?#{1,6}\s|[-*+]\s|\d+[.)]\s)/.test(next)) break
        const row = splitTableRow(next)
        if (!row?.length) break
        rows.push(row)
        i++
      }
      nodes.push(renderTable(headers, delimiters.map(tableAlignment), rows, keyIdx++))
      continue
    }
    const match = line.match(/^([ \t]*)([-*+]|\d+[.)])\s+(.+)$/)
    if (match) {
      flushPara()
      const indent = match[1].replace(/\t/g, '    ').length
      const kind = /^\d/.test(match[2]) ? 'ol' : 'ul'
      while (stack.length > 1 && indent < stack[stack.length - 1].indent) stack.pop()
      let current = stack[stack.length - 1]
      if (current && indent > current.indent && current.items.length && stack.length < 5) {
        const child: ListBlock = { kind, indent, items: [] }
        current.items[current.items.length - 1].children.push(child)
        stack.push(child)
        current = child
      } else if (current && current.kind !== kind && stack.length > 1) {
        const parent = stack[stack.length - 2]
        const child: ListBlock = { kind, indent, items: [] }
        parent.items[parent.items.length - 1].children.push(child)
        stack[stack.length - 1] = child
        current = child
      } else if (!current || current.kind !== kind || indent < current.indent) {
        flushList()
        list = { kind, indent, items: [] }
        stack = [list]
        current = list
      }
      current.items.push({ text: match[3], children: [] })
      continue
    }
    flushList()
    para.push(line)
  }
  flushPara(); flushList()
  return nodes
}
