import { useCallback, useEffect, useRef, useState } from 'react'
import { saveBlobWithFallback } from '../../../platform/desktop/files'
import {
  downloadTsfFile,
  fetchTsfFile,
  fetchTsfStatus,
  fetchTsfTree,
  searchInsideTsfFile,
  searchTsf,
} from '../tsfApi'
import type {
  TsfFileResponse,
  TsfSearchResult,
  TsfSessionInfo,
  TsfStatusResponse,
  TsfTreeResponse,
} from '../types'

export type SearchMode = 'filename' | 'content'
export type WorkbenchTab = 'overview' | 'explorer' | 'smart_search' | 'health' | 'evidence' | 'logs' | 'timeline' | 'globalprotect' | 'config' | 'running_config'

export function useTsfExplorer(
  session: TsfSessionInfo,
  initialRootTree?: TsfTreeResponse,
  initialStatus?: TsfStatusResponse,
) {
  const [searchMode, setSearchMode] = useState<SearchMode>('filename')
  const [workbenchTab, setWorkbenchTab] = useState<WorkbenchTab>('overview')
  const [query, setQuery] = useState('')
  const [searching, setSearching] = useState(false)
  const [searchError, setSearchError] = useState<string | null>(null)
  const [searchResults, setSearchResults] = useState<TsfSearchResult[] | null>(null)
  const [resultsQuery, setResultsQuery] = useState('')
  const [resultsMode, setResultsMode] = useState<SearchMode>('filename')
  const [viewMode, setViewMode] = useState<'viewer' | 'results'>('viewer')

  const [status, setStatus] = useState<TsfStatusResponse | null>(initialStatus ?? null)
  const [dirCache, setDirCache] = useState<Record<string, TsfTreeResponse>>(() => {
    const initial: Record<string, TsfTreeResponse> = {}
    if (initialRootTree) initial[''] = initialRootTree
    return initial
  })
  const [expandedDirs, setExpandedDirs] = useState<Record<string, boolean>>({})
  const [dirLoading, setDirLoading] = useState<Record<string, boolean>>({})
  const [treeError, setTreeError] = useState<string | null>(null)

  const [selectedPath, setSelectedPath] = useState('')
  const [fileData, setFileData] = useState<TsfFileResponse | null>(null)
  const [fileLoading, setFileLoading] = useState(false)
  const [fileError, setFileError] = useState<string | null>(null)
  const [highlightLine, setHighlightLine] = useState(0)
  const [downloadStatus, setDownloadStatus] = useState('')
  const [downloading, setDownloading] = useState(false)
  const [inFileQuery, setInFileQuery] = useState('')
  const [inFileMatches, setInFileMatches] = useState<{ line_number: number; line_text: string }[] | null>(null)
  const [inFileSearching, setInFileSearching] = useState(false)
  const [inFileError, setInFileError] = useState<string | null>(null)
  const [inFileVisibleCount, setInFileVisibleCount] = useState(50)

  const jumpRowRef = useRef<HTMLDivElement | null>(null)
  const fileReqRef = useRef(0)
  const searchReqRef = useRef(0)
  const inFileSearchReqRef = useRef(0)
  const searchAbortRef = useRef<AbortController | null>(null)
  const searchingRef = useRef(false)
  const activeSearchKeyRef = useRef<string | null>(null)
  const inFileAbortRef = useRef<AbortController | null>(null)
  const activeInFileSearchKeyRef = useRef<string | null>(null)

  const loadDirectory = useCallback(async (dirPath: string) => {
    setDirLoading((prev) => ({ ...prev, [dirPath]: true }))
    setTreeError(null)
    try {
      const data = await fetchTsfTree(session.sessionId, dirPath)
      setDirCache((prev) => ({ ...prev, [dirPath]: data }))
    } catch (cause) {
      setTreeError(cause instanceof Error ? cause.message : 'Failed to load directory.')
    } finally {
      setDirLoading((prev) => ({ ...prev, [dirPath]: false }))
    }
  }, [session.sessionId])

  useEffect(() => {
    if (initialRootTree) return
    let active = true
    void fetchTsfTree(session.sessionId, '')
      .then((data) => {
        if (active) setDirCache((prev) => ({ ...prev, '': data }))
      })
      .catch((cause) => {
        if (active) setTreeError(cause instanceof Error ? cause.message : 'Failed to load directory.')
      })
    return () => { active = false }
  }, [initialRootTree, session.sessionId])

  useEffect(() => {
    if (status?.content_ready) return
    let active = true
    let timer: number | undefined

    const poll = async () => {
      try {
        const next = await fetchTsfStatus(session.sessionId)
        if (!active) return
        setStatus(next)
        if (!next.content_ready) {
          timer = window.setTimeout(poll, 1000)
        }
      } catch {
        if (active) {
          timer = window.setTimeout(poll, 1500)
        }
      }
    }

    void poll()
    return () => {
      active = false
      if (timer !== undefined) window.clearTimeout(timer)
    }
  }, [session.sessionId, status?.content_ready])

  useEffect(() => {
    if (highlightLine > 0 && jumpRowRef.current) {
      jumpRowRef.current.scrollIntoView({ block: 'center' })
    }
  }, [fileData, highlightLine])

  const openFile = useCallback(async (relPath: string, page = 0, jumpLine = 0) => {
    const reqId = ++fileReqRef.current
    searchAbortRef.current?.abort()
    searchAbortRef.current = null
    searchReqRef.current += 1
    searchingRef.current = false
    activeSearchKeyRef.current = null
    queueMicrotask(() => setSearching(false))
    inFileAbortRef.current?.abort()
    inFileAbortRef.current = null
    inFileSearchReqRef.current += 1
    activeInFileSearchKeyRef.current = null
    setInFileSearching(false)
    setInFileError(null)
    if (relPath !== selectedPath || jumpLine === 0) {
      setInFileQuery('')
      setInFileMatches(null)
      setInFileVisibleCount(50)
    }
    setSelectedPath(relPath)
    setViewMode('viewer')
    setFileLoading(true)
    setFileError(null)
    setDownloadStatus('')
    setHighlightLine(jumpLine)
    if (jumpLine === 0) {
      setInFileQuery('')
      setInFileMatches(null)
    }
    try {
      const data = await fetchTsfFile(session.sessionId, relPath, page, jumpLine)
      if (reqId !== fileReqRef.current) return
      setFileData(data)
    } catch (cause) {
      if (reqId !== fileReqRef.current) return
      setFileError(cause instanceof Error ? cause.message : 'Failed to load file.')
      setFileData(null)
    } finally {
      if (reqId === fileReqRef.current) setFileLoading(false)
    }
  }, [selectedPath, session.sessionId])

  const toggleDir = useCallback((dirPath: string) => {
    setExpandedDirs((prev) => {
      const nextOpen = !prev[dirPath]
      if (nextOpen && !dirCache[dirPath] && !dirLoading[dirPath]) {
        void loadDirectory(dirPath)
      }
      return { ...prev, [dirPath]: nextOpen }
    })
  }, [dirCache, dirLoading, loadDirectory])

  const runSearch = useCallback(async () => {
    const trimmed = query.trim()
    const searchKey = `${session.sessionId}:${searchMode}:${trimmed}`
    if (!trimmed || (searchingRef.current && activeSearchKeyRef.current === searchKey)) return
    searchingRef.current = true
    searchAbortRef.current?.abort()
    const controller = new AbortController()
    searchAbortRef.current = controller
    const reqId = ++searchReqRef.current
    activeSearchKeyRef.current = searchKey
    setSearching(true)
    setSearchError(null)
    setSearchResults(null)
    setResultsQuery(trimmed)
    setViewMode('results')
    try {
      const res = await searchTsf(session.sessionId, searchMode, trimmed, controller.signal)
      if (reqId !== searchReqRef.current || controller.signal.aborted) return
      setResultsMode(res.mode)
      setSearchResults(res.results)
    } catch (cause) {
      if (reqId !== searchReqRef.current || controller.signal.aborted) return
      setSearchError(cause instanceof Error ? cause.message : 'TSF search failed.')
    } finally {
      if (reqId === searchReqRef.current) {
        searchAbortRef.current = null
        searchingRef.current = false
        activeSearchKeyRef.current = null
        setSearching(false)
      }
    }
  }, [query, searchMode, session.sessionId])

  const handleJumpToExplorer = useCallback((relPath: string, lineNo = 0) => {
    const parts = relPath.split('/').slice(0, -1)
    if (parts.length > 0) {
      setExpandedDirs((prev) => {
        const next = { ...prev }
        for (let i = 1; i <= parts.length; i++) {
          const dir = parts.slice(0, i).join('/')
          next[dir] = true
          if (!dirCache[dir] && !dirLoading[dir]) {
            void loadDirectory(dir)
          }
        }
        return next
      })
    }
    setWorkbenchTab('explorer')
    void openFile(relPath, 0, lineNo)
  }, [dirCache, dirLoading, loadDirectory, openFile])

  const runInFileSearch = useCallback(async () => {
    if (!fileData?.rel_path || !inFileQuery.trim()) return
    const searchKey = `${session.sessionId}:${fileData.rel_path}:${inFileQuery.trim()}`
    if (activeInFileSearchKeyRef.current === searchKey) return
    inFileAbortRef.current?.abort()
    const controller = new AbortController()
    inFileAbortRef.current = controller
    const reqId = ++inFileSearchReqRef.current
    activeInFileSearchKeyRef.current = searchKey
    const path = fileData.rel_path
    const trimmed = inFileQuery.trim()
    setInFileSearching(true)
    setInFileError(null)
    setInFileMatches(null)
    setInFileVisibleCount(50)
    try {
      const res = await searchInsideTsfFile(session.sessionId, path, trimmed, 200, controller.signal)
      if (reqId !== inFileSearchReqRef.current || controller.signal.aborted || path !== selectedPath) return
      setInFileMatches(res.matches)
    } catch (cause) {
      if (reqId !== inFileSearchReqRef.current || controller.signal.aborted || path !== selectedPath) return
      setInFileError(cause instanceof Error ? cause.message : 'Search inside file failed.')
    } finally {
      if (reqId === inFileSearchReqRef.current) {
        inFileAbortRef.current = null
        activeInFileSearchKeyRef.current = null
        setInFileSearching(false)
      }
    }
  }, [fileData, inFileQuery, selectedPath, session.sessionId])

  const clearSearch = useCallback(() => {
    searchAbortRef.current?.abort()
    searchAbortRef.current = null
    searchReqRef.current += 1
    searchingRef.current = false
    activeSearchKeyRef.current = null
    queueMicrotask(() => setSearching(false))
    setQuery('')
    setSearchResults(null)
    setSearchError(null)
    setResultsQuery('')
    setViewMode('viewer')
  }, [])

  const clearInFileSearch = useCallback(() => {
    inFileAbortRef.current?.abort()
    inFileAbortRef.current = null
    inFileSearchReqRef.current += 1
    activeInFileSearchKeyRef.current = null
    setInFileSearching(false)
    setInFileError(null)
    setInFileQuery('')
    setInFileMatches(null)
    setInFileVisibleCount(50)
  }, [])

  useEffect(() => {
    return () => {
      searchAbortRef.current?.abort()
      inFileAbortRef.current?.abort()
      fileReqRef.current += 1
      searchReqRef.current += 1
      searchingRef.current = false
      activeSearchKeyRef.current = null
      activeInFileSearchKeyRef.current = null
      inFileSearchReqRef.current += 1
    }
  }, [session.sessionId])

  useEffect(() => {
    searchAbortRef.current?.abort()
    searchAbortRef.current = null
    searchingRef.current = false
    activeSearchKeyRef.current = null
    queueMicrotask(() => setSearching(false))
    return () => {
      searchAbortRef.current?.abort()
      searchAbortRef.current = null
      searchReqRef.current += 1
      activeSearchKeyRef.current = null
    }
  }, [searchMode, session.sessionId])

  const handleDownload = useCallback(async (relPath: string) => {
    setDownloading(true)
    setDownloadStatus('')
    try {
      const blob = await downloadTsfFile(session.sessionId, relPath)
      const name = relPath.split('/').pop() || 'tsf-file'
      const saved = await saveBlobWithFallback(blob, name)
      if (saved.status === 'saved') {
        setDownloadStatus(`Saved: ${saved.path || saved.filename}`)
      } else if (saved.status === 'downloaded') {
        setDownloadStatus(`Download started: ${saved.filename}`)
      }
    } catch (cause) {
      setDownloadStatus(cause instanceof Error ? cause.message : 'Download failed.')
    } finally {
      setDownloading(false)
    }
  }, [session.sessionId])

  const collapseTree = useCallback(() => setExpandedDirs({}), [])
  const expandLoadedTree = useCallback(() => setExpandedDirs(Object.fromEntries(Object.keys(dirCache).filter(Boolean).map(path => [path, true]))), [dirCache])

  return {
    searchMode,
    setSearchMode,
    workbenchTab,
    setWorkbenchTab,
    query,
    setQuery,
    searching,
    searchError,
    searchResults,
    resultsQuery,
    resultsMode,
    viewMode,
    setViewMode,
    status,
    dirCache,
    expandedDirs,
    dirLoading,
    treeError,
    selectedPath,
    fileData,
    fileLoading,
    fileError,
    highlightLine,
    downloadStatus,
    setDownloadStatus,
    downloading,
    inFileQuery,
    setInFileQuery,
    inFileMatches,
    inFileSearching,
    inFileError,
    inFileVisibleCount,
    setInFileVisibleCount,
    jumpRowRef,
    openFile,
    toggleDir,
    collapseTree,
    expandLoadedTree,
    runSearch,
    handleJumpToExplorer,
    runInFileSearch,
    clearSearch,
    clearInFileSearch,
    handleDownload,
  }
}
