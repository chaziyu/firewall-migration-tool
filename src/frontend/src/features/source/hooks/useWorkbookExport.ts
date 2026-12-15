import { useCallback, useRef, useState } from 'react'
import { updatePreferences } from '../../../storage/preferencesStore'
import { useUserPreferences } from '../../../storage/useUserPreferences'
import { saveBlobWithFallback } from '../../../platform/desktop/files'
import { discardTransfer } from '../../../platform/desktop/transfers'
import { downloadSourceWorkbook } from '../sourceApi'
import type { SourcePreviewData, SourceVendor } from '../types'

export function useWorkbookExport(params: {
  preview: SourcePreviewData | null
  previewId: string
  vendor: SourceVendor
  file: File | null
  analysisRequestRef: React.MutableRefObject<number>
}) {
  const { preview, previewId, vendor, file, analysisRequestRef } = params
  const [exporting, setExporting] = useState(false)
  const [exportStatus, setExportStatus] = useState('')
  const [exportError, setExportError] = useState<string | null>(null)
  const preferences = useUserPreferences()
  const exportRequest = useRef(0)
  const exportController = useRef<AbortController | null>(null)

  const excelProfile = preferences.excel_profiles[vendor] ?? 'fast'
  const setExcelProfile = useCallback(
    (profile: 'fast' | 'full') => { void updatePreferences({ excel_profiles: { [vendor]: profile } }) },
    [vendor],
  )

  const cancelExport = useCallback(() => {
    exportController.current?.abort()
    exportController.current = null
    setExportStatus('')
    setExportError(null)
    setExporting(false)
    exportRequest.current++
  }, [])

  const exportWorkbook = useCallback(async () => {
    if (!previewId || !preview?.source_evidence) return
    const request = analysisRequestRef.current
    const exportId = ++exportRequest.current
    exportController.current?.abort()
    const controller = new AbortController()
    exportController.current = controller
    const current = () => request === analysisRequestRef.current && exportId === exportRequest.current
    setExporting(true)
    setExportStatus('')
    setExportError(null)
    try {
      const blob = await downloadSourceWorkbook(vendor, preview.source_evidence, excelProfile, controller.signal)
      if (!current()) {
        if ('token' in blob) await discardTransfer(blob.token)
        return
      }
      const rawSource = String(preview.source_evidence.source_name || file?.name || '')
      const stem = rawSource
        .replace(/^.*[\\/]/, '')
        .replace(/\.[^.]+$/, '')
        .replace(/[^A-Za-z0-9._-]+/g, '_')
        .replace(/^_+|_+$/g, '')
      const targetName = stem ? `${stem}-${vendor}-report.xlsx` : `${vendor}-source-report.xlsx`
      const result = await saveBlobWithFallback(blob, targetName)
      if (!current()) return
      if (result.status === 'cancelled') setExportStatus('Workbook export cancelled.')
      else if (result.status === 'saved') setExportStatus(`${vendor} ${excelProfile.toUpperCase()} workbook saved: ${result.path || result.filename}.`)
      else setExportStatus(`${vendor} ${excelProfile.toUpperCase()} workbook ready. Download started: ${result.filename}.`)
    } catch (cause) {
      if (current() && !controller.signal.aborted) setExportError(cause instanceof Error ? cause.message : 'Workbook export failed')
    } finally {
      if (current()) {
        setExporting(false)
        exportController.current = null
      }
    }
  }, [previewId, preview, vendor, excelProfile, file, analysisRequestRef])

  return {
    exporting,
    exportStatus,
    setExportStatus,
    exportError,
    excelProfile,
    setExcelProfile,
    exportWorkbook,
    cancelExport,
  }
}
