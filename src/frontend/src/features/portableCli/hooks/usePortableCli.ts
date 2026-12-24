import { useMemo, useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { saveBlobWithFallback } from '../../../platform/desktop/files'
import {
  generateFortiGatePortableCliLoaded,
  generateFortiGatePortableCliUpload,
} from '../../source/sourceApi'
import type {
  PortableCliCategory,
  PortableCliResponse,
  PortableCliRisk,
  PortableCliSecretMode,
  SourceVendor,
} from '../../source/types'
import { DEFAULT_CATEGORY_IDS } from '../portableCliCategories'

export type OutputTab = 'parts' | 'combined' | 'secrets'

export function riskBadgeProps(risk: PortableCliRisk): { variant: 'allow' | 'warn' | 'info' | 'deny'; text: string } {
  if (risk === 'safe') return { variant: 'allow', text: 'Portable' }
  if (risk === 'warn') return { variant: 'warn', text: 'Review references / secrets' }
  if (risk === 'model_dependent') return { variant: 'info', text: 'Model-dependent' }
  return { variant: 'deny', text: 'Hardware / HA risk' }
}

async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text)
      return true
    } catch {
      /* Fall back to textarea execCommand below. */
    }
  }
  if (typeof document !== 'undefined' && typeof document.execCommand === 'function') {
    const area = document.createElement('textarea')
    area.value = text
    area.setAttribute('readonly', '')
    area.style.position = 'fixed'
    area.style.opacity = '0'
    document.body.appendChild(area)
    area.select()
    try {
      return document.execCommand('copy')
    } finally {
      document.body.removeChild(area)
    }
  }
  return false
}

export function usePortableCli(vendor?: SourceVendor, sourceEvidence?: SourceEvidence | null) {
  const hasLoadedFortiGate = Boolean(sourceEvidence && vendor === 'fortigate')
  const [sourceChoice, updateSourceChoice] = useState<'loaded' | 'upload'>(hasLoadedFortiGate ? 'loaded' : 'upload')
  const [uploadFile, updateUploadFile] = useState<File | null>(null)
  const [selectedCategories, setSelectedCategories] = useState<string[]>(DEFAULT_CATEGORY_IDS)
  const [secretMode, setSecretMode] = useState<PortableCliSecretMode>('comment_todo')
  const [selectedVdom, setSelectedVdom] = useState<string>('')
  const [stripVdomWrapper, setStripVdomWrapper] = useState(false)
  const [interfaceMap, setInterfaceMap] = useState<Record<string, string>>({})
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [statusMessage, setStatusMessage] = useState('')
  const [result, setResult] = useState<PortableCliResponse | null>(null)
  const [activeTab, setActiveTab] = useState<OutputTab>('parts')
  const [showResults, setShowResults] = useState(false)

  const effectiveSourceChoice = hasLoadedFortiGate ? sourceChoice : 'upload'

  const categoryCountsById = useMemo(() => {
    const map = new Map<string, PortableCliCategory>()
    for (const cat of result?.available_categories ?? []) {
      map.set(cat.id, cat)
    }
    return map
  }, [result])

  function editSettings() {
    setShowResults(false)
    setError(null)
    setStatusMessage('')
  }

  function resetSourceMetadata() {
    editSettings()
    setResult(null)
    setSelectedVdom('')
    setStripVdomWrapper(false)
    setInterfaceMap({})
  }

  function setSourceChoice(choice: 'loaded' | 'upload') {
    if (choice === effectiveSourceChoice) return
    resetSourceMetadata()
    updateSourceChoice(choice)
  }

  function setUploadFile(file: File | null) {
    resetSourceMetadata()
    updateUploadFile(file)
  }

  function toggleCategory(id: string) {
    setSelectedCategories((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    )
  }

  function applyPreset(ids: string[]) {
    setSelectedCategories(ids)
  }

  async function handleGenerate(override?: Partial<{
    categories: string[]
    secretMode: PortableCliSecretMode
    vdom: string
    stripVdom: boolean
  }>) {
    setError(null)
    setStatusMessage('')
    const cats = override?.categories ?? selectedCategories
    const secMode = override?.secretMode ?? secretMode
    const vdomVal = override?.vdom ?? selectedVdom
    const stripVal = override?.stripVdom ?? stripVdomWrapper

    if (cats.length === 0) {
      setError('Select at least one FortiGate configuration category to copy.')
      return
    }
    if (effectiveSourceChoice === 'upload' && !uploadFile) {
      setError('Choose a FortiGate (.conf, .cfg, .txt) configuration file first.')
      return
    }

    const options = {
      categories: cats,
      secret_mode: secMode,
      ...(vdomVal ? { vdoms: [vdomVal] } : {}),
      strip_vdom_wrapper: stripVal,
      interface_map: interfaceMap,
    }

    setShowResults(false)
    setLoading(true)
    try {
      const res = effectiveSourceChoice === 'loaded' && sourceEvidence
        ? await generateFortiGatePortableCliLoaded(sourceEvidence, options)
        : await generateFortiGatePortableCliUpload(uploadFile!, options)
      setResult(res)
      setActiveTab('parts')
      setShowResults(true)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Portable CLI generation failed.')
    } finally {
      setLoading(false)
    }
  }

  async function handleCopy(label: string, text: string) {
    const ok = await copyTextToClipboard(text)
    if (ok) {
      setStatusMessage(`Copied ${label} (${text.split(/\r?\n/).length.toLocaleString()} lines) to clipboard.`)
    } else {
      setError('Clipboard copy failed in this browser context. Use Download .cli instead.')
    }
  }

  async function handleDownloadCli() {
    if (!showResults || !result || !result.combined_cli) return
    const blob = new Blob([result.combined_cli], { type: 'text/plain;charset=utf-8' })
    const saved = await saveBlobWithFallback(blob, result.output_filename)
    if (saved.status === 'saved') {
      setStatusMessage(`Saved: ${saved.path || saved.filename}`)
    } else if (saved.status === 'downloaded') {
      setStatusMessage(`Download started: ${saved.filename}`)
    }
  }

  return {
    hasLoadedFortiGate,
    effectiveSourceChoice,
    setSourceChoice,
    uploadFile,
    setUploadFile,
    selectedCategories,
    toggleCategory,
    applyPreset,
    secretMode,
    setSecretMode,
    selectedVdom,
    setSelectedVdom,
    stripVdomWrapper,
    setStripVdomWrapper,
    interfaceMap,
    setInterfaceMap,
    loading,
    error,
    statusMessage,
    setStatusMessage,
    result,
    showResults,
    editSettings,
    activeTab,
    setActiveTab,
    categoryCountsById,
    handleGenerate,
    handleCopy,
    handleDownloadCli,
  }
}
