import { useEffect, useMemo, useState } from 'react'
import { saveBlobWithFallback } from '../../../platform/desktop/files'
import {
  analyzeTsfLogFile,
  analyzeUploadedDiagnosticFile,
  exportTsfLogReport,
  fetchTsfFileList,
  fetchTsfLogRows,
  type TsfDiagnosticContent,
} from '../tsfApi'
import type { TsfLogAnalyzeResponse, TsfLogRowsResponse, TsfLogWindow } from '../types'

export type LogTab = 'overview' | 'timeline' | 'vpn' | 'findings' | 'connections' | 'raw'

export function useTsfLogAnalyzer(sessionId: string) {
  const [tsfFiles, setTsfFiles] = useState<string[]>([])
  const [selectedTsfPath, setSelectedTsfPath] = useState('')
  const [standaloneFile, setStandaloneFile] = useState<File | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [analysis, setAnalysis] = useState<TsfLogAnalyzeResponse | null>(null)
  const [windowStart, setWindowStart] = useState('')
  const [windowEnd, setWindowEnd] = useState('')
  const [analyzedWindow, setAnalyzedWindow] = useState<TsfLogWindow>({ start: '', end: '' })

  const [selectedCategories, setSelectedCategories] = useState<string[]>([])
  const [selectedLevels, setSelectedLevels] = useState<string[]>([])
  const [filterQuery, setFilterQuery] = useState('')
  const [activeTab, setActiveTab] = useState<LogTab>('overview')

  const [timelinePage, setTimelinePage] = useState(1)
  const [rawPage, setRawPage] = useState(1)
  const [pageResult, setPageResult] = useState<{ key: string; data: TsfLogRowsResponse } | null>(null)
  const unfiltered = Boolean(analysis && !filterQuery.trim() && selectedCategories.length === analysis.categories.length && selectedLevels.length === analysis.levels.length && analysis.categories.every(c => selectedCategories.includes(c)) && analysis.levels.every(l => selectedLevels.includes(l)))
  const pageKey = JSON.stringify([analysis?.scan_id, activeTab, timelinePage, rawPage, selectedCategories, selectedLevels, filterQuery])
  const needsPage = Boolean(analysis && (!unfiltered || activeTab === 'timeline' || activeTab === 'raw'))
  const pagedData = needsPage && pageResult?.key === pageKey ? pageResult.data : null
  const [selectedConversationIdx, setSelectedConversationIdx] = useState(0)
  const [selectedTraceIdx, setSelectedTraceIdx] = useState(0)

  const [reportCustomer, setReportCustomer] = useState('')
  const [reportFmt, setReportFmt] = useState<'text' | 'excel' | 'word' | 'pdf'>('excel')
  const [reportContent, setReportContent] = useState<TsfDiagnosticContent>('findings')
  const [exporting, setExporting] = useState(false)
  const [dlStatus, setDlStatus] = useState('')

  useEffect(() => {
    let active = true
    void fetchTsfFileList(sessionId)
      .then((res) => {
        if (active) setTsfFiles(res.files)
      })
      .catch(() => { /* optional file list */ })
    return () => { active = false }
  }, [sessionId])

  async function handleAnalyze(
    file = standaloneFile, path = selectedTsfPath,
    window: TsfLogWindow = { start: windowStart, end: windowEnd },
    cursor?: string,
  ) {
    setError(null)
    if (!file && !path) {
      setError('Select a TSF file or upload a standalone diagnostic log/archive.')
      return
    }
    setLoading(true)
    setAnalysis(null)
    setPageResult(null)
    try {
      const res = file
        ? await analyzeUploadedDiagnosticFile(file, sessionId)
        : cursor ? await analyzeTsfLogFile(sessionId, path, window, cursor) : await analyzeTsfLogFile(sessionId, path, window)
      setAnalysis(res)
      setAnalyzedWindow(window)
      setSelectedCategories(res.categories)
      setSelectedLevels(res.levels)
      setFilterQuery('')
      setTimelinePage(1)
      setRawPage(1)
      setPageResult(null)
      setSelectedConversationIdx(0)
      setSelectedTraceIdx(0)
      setActiveTab('overview')
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to analyze diagnostic log.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (!analysis || !needsPage) return
    let active = true
    const view = activeTab === 'raw' ? 'raw' : 'timeline'
    const page = activeTab === 'raw' ? rawPage : timelinePage
    void fetchTsfLogRows(analysis.scan_id, {
      view,
      page,
      categories: selectedCategories,
      levels: selectedLevels,
      query: filterQuery,
    })
      .then((res) => {
        if (active) setPageResult({ key: pageKey, data: res })
      })
      .catch((err: unknown) => {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load filtered log rows.')
      })
    return () => { active = false }
  }, [analysis, activeTab, timelinePage, rawPage, selectedCategories, selectedLevels, filterQuery, needsPage, pageKey])

  async function handleExportReport() {
    if (!analysis) return
    setExporting(true)
    setDlStatus('')
    setError(null)
    try {
      const blob = await exportTsfLogReport(analysis.scan_id, reportFmt, reportCustomer, {
        categories: selectedCategories,
        levels: selectedLevels,
        query: filterQuery,
        content: reportContent,
      })
      const ext = reportFmt === 'text' ? 'txt' : reportFmt === 'excel' ? 'xlsx' : reportFmt === 'word' ? 'docx' : 'pdf'
      const saved = await saveBlobWithFallback(blob, `diagnostic_report.${ext}`)
      if (saved.status === 'saved') setDlStatus(`Saved: ${saved.path || saved.filename}`)
      else if (saved.status === 'downloaded') setDlStatus(`Download started: ${saved.filename}`)
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Diagnostic report export failed.')
    } finally {
      setExporting(false)
    }
  }

  const effectiveFindings = pagedData?.findings ?? analysis?.findings ?? []
  const effectiveGrouped = pagedData?.grouped_observations ?? analysis?.grouped_observations ?? []
  const effectiveTraces = pagedData?.trace_groups ?? analysis?.trace_groups ?? []
  const effectiveStages = pagedData?.vpn_stages ?? analysis?.vpn_stages ?? []
  const effectiveCaptures = pagedData?.capture_summary ?? analysis?.capture_summary ?? []
  const effectiveTunnels = pagedData?.tunnel_summary ?? analysis?.tunnel_summary ?? []
  const effectiveChecks = pagedData?.review_checks ?? analysis?.review_checks ?? []
  const effectiveConversations = pagedData?.conversations ?? analysis?.conversations ?? []
  const effectiveCategories = useMemo(
    () => pagedData?.category_counts ?? analysis?.category_counts ?? [],
    [pagedData?.category_counts, analysis?.category_counts],
  )
  const maxCatCount = useMemo(
    () => Math.max(1, ...effectiveCategories.map((c) => c.count)),
    [effectiveCategories],
  )

  const activeConv = effectiveConversations[selectedConversationIdx] ?? effectiveConversations[0] ?? null
  const activeTrace = effectiveTraces[selectedTraceIdx] ?? effectiveTraces[0] ?? null
  const traceEvents = useMemo(() => {
    if (!activeTrace || !analysis) return []
    const srcRows = (pagedData?.rows ?? analysis.timeline_preview) as Record<string, unknown>[]
    return srcRows.filter((r) => r.File === activeTrace.File && r.Trace === activeTrace.Trace).slice(0, 100)
  }, [activeTrace, analysis, pagedData])

  return {
    tsfFiles,
    selectedTsfPath,
    setSelectedTsfPath,
    standaloneFile,
    setStandaloneFile,
    loading,
    error,
    analysis,
    windowStart,
    setWindowStart,
    windowEnd,
    analyzedWindow,
    setWindowEnd,
    selectedCategories,
    setSelectedCategories,
    selectedLevels,
    setSelectedLevels,
    filterQuery,
    setFilterQuery,
    activeTab,
    setActiveTab,
    timelinePage,
    setTimelinePage,
    rawPage,
    setRawPage,
    pagedData,
    setSelectedConversationIdx,
    selectedTraceIdx,
    setSelectedTraceIdx,
    reportCustomer,
    setReportCustomer,
    reportFmt,
    setReportFmt,
    reportContent,
    setReportContent,
    exporting,
    dlStatus,
    setDlStatus,
    handleAnalyze,
    clearAnalysis: () => { setAnalysis(null); setPageResult(null); setError(null) },
    handleExportReport,
    effectiveFindings,
    effectiveGrouped,
    effectiveTraces,
    effectiveStages,
    effectiveCaptures,
    effectiveTunnels,
    effectiveChecks,
    effectiveConversations,
    effectiveCategories,
    maxCatCount,
    activeConv,
    traceEvents,
  }
}
