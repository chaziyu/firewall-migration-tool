import { useState } from 'react'
import type { TsfEventRow } from '../types'

export const MAX_EVIDENCE_ITEMS = 200

export function evidenceKey(row: Pick<TsfEventRow, 'File' | 'Line' | 'EndLine'>) {
  return JSON.stringify([row.File, row.Line, row.EndLine ?? row.Line])
}

export function useTsfInvestigation() {
  const [evidence, setEvidence] = useState<TsfEventRow[]>([])
  const [summary, setSummary] = useState('')
  const [pathFilter, setPathFilter] = useState('show_log_system')
  const [query, setQuery] = useState('critical,error,warning,failed')

  function toggleEvidence(row: TsfEventRow) {
    const key = evidenceKey(row)
    setEvidence(previous => {
      if (previous.some(item => evidenceKey(item) === key)) return previous.filter(item => evidenceKey(item) !== key)
      if (previous.length >= MAX_EVIDENCE_ITEMS) return previous
      return [...previous, { ...row, Text: row.Text.slice(0, 16000), Context: row.Context?.slice(0, 16000) ?? '' }]
    })
  }

  return { evidence, summary, setSummary, toggleEvidence, pathFilter, setPathFilter, query, setQuery }
}

export type TsfInvestigation = ReturnType<typeof useTsfInvestigation>
