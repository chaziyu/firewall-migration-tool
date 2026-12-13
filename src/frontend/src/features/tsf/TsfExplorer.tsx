import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import { tabKeyboard } from '../../components/common/tabKeyboard'
import { saveBlobWithFallback } from '../../utils/desktop'
import { TsfEvidencePanel } from './TsfEvidencePanel'
import { TsfHealthPanel } from './TsfHealthPanel'
import { TsfLogAnalyzerPanel } from './TsfLogAnalyzerPanel'
import { TsfSmartSearchPanel } from './TsfSmartSearchPanel'
import {
  downloadTsfFile,
  fetchTsfFile,
  fetchTsfStatus,
  fetchTsfTree,
  searchInsideTsfFile,
  searchTsf,
} from './tsfApi'
import { computeTsfSidebarWidth } from './tsfLayout'
import type {
  TsfFileResponse,
  TsfSearchResult,
  TsfSessionInfo,
  TsfStatusResponse,
  TsfTreeResponse,
} from './types'

type SearchMode = 'filename' | 'content'
type WorkbenchTab = 'explorer' | 'smart_search' | 'health' | 'evidence' | 'logs'

export function TsfExplorer({
  session,
  initialRootTree,
  initialStatus,
  onSidebarSlotChange,
}: {
  session: TsfSessionInfo
  initialRootTree?: TsfTreeResponse
  initialStatus?: TsfStatusResponse
  onSidebarSlotChange?: (slot: { content: ReactNode; widthPx?: number | null } | null) => void
}) {
  const [searchMode, setSearchMode] = useState<SearchMode>('filename')
  const [workbenchTab, setWorkbenchTab] = useState<WorkbenchTab>('explorer')
  const [query, setQuery] = useState('')
  const [searching, setSearching] = useState(false)
  const [searchError, setSearchError] = useState<string | null>(null)
  const [searchResults, setSearchResults] = useState<TsfSearchResult[] | null>(null)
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

  const jumpRowRef = useRef<HTMLDivElement | null>(null)
  const fileReqRef = useRef(0)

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
  }, [session.sessionId])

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
    if (!trimmed) return
    setSearching(true)
    setSearchError(null)
    setViewMode('results')
    try {
      const res = await searchTsf(session.sessionId, searchMode, trimmed)
      setResultsMode(res.mode)
      setSearchResults(res.results)
    } catch (cause) {
      setSearchError(cause instanceof Error ? cause.message : 'TSF search failed.')
      setSearchResults([])
    } finally {
      setSearching(false)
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
    setInFileSearching(true)
    try {
      const res = await searchInsideTsfFile(session.sessionId, fileData.rel_path, inFileQuery.trim())
      setInFileMatches(res.matches)
    } catch {
      setInFileMatches([])
    } finally {
      setInFileSearching(false)
    }
  }, [fileData?.rel_path, inFileQuery, session.sessionId])

  const clearSearch = useCallback(() => {
    setQuery('')
    setSearchResults(null)
    setSearchError(null)
    setViewMode('viewer')
  }, [])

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

  const renderTreeBranch = useCallback(function renderBranch(dirPath: string, depth: number): ReactNode {
    const entry = dirCache[dirPath]
    if (!entry) {
      if (dirLoading[dirPath]) {
        return <div className="tsf-tree-empty" style={{ paddingLeft: `${depth * 14 + 10}px` }}>Loading…</div>
      }
      return null
    }
    if (entry.dirs.length === 0 && entry.files.length === 0) {
      return <div className="tsf-tree-empty" style={{ paddingLeft: `${depth * 14 + 10}px` }}>(empty)</div>
    }
    return (
      <>
        {entry.dirs.map((subDir) => {
          const name = subDir.split('/').pop() || subDir
          const isOpen = Boolean(expandedDirs[subDir])
          return (
            <div key={subDir}>
              <button
                type="button"
                className="tsf-tree-node tsf-tree-dir"
                style={{ paddingLeft: `${depth * 14 + 8}px` }}
                aria-expanded={isOpen}
                onClick={() => toggleDir(subDir)}
              >
                <span className="tsf-tree-caret" aria-hidden="true">{isOpen ? '▾' : '▸'}</span>
                <span className="tsf-tree-label">{name}</span>
              </button>
              {isOpen && renderBranch(subDir, depth + 1)}
            </div>
          )
        })}
        {entry.files.map((file) => {
          const selected = file.rel_path === selectedPath
          return (
            <button
              key={file.rel_path}
              type="button"
              className={`tsf-tree-node tsf-tree-file${selected ? ' selected' : ''}`}
              style={{ paddingLeft: `${depth * 14 + 22}px` }}
              title={file.rel_path}
              onClick={() => void openFile(file.rel_path, 0, 0)}
            >
              <span className="tsf-tree-label">{file.name}</span>
              <span className="tsf-tree-size">{file.size_human}</span>
            </button>
          )
        })}
      </>
    )
  }, [dirCache, dirLoading, expandedDirs, openFile, selectedPath, toggleDir])

  const totalFiles = status?.total_files ?? session.totalFiles
  const contentReady = status?.content_ready ?? false
  const contentPct = Math.round((status?.content_progress ?? 0) * 100)

  const archiveTreePanel = useMemo(() => (
    <div
      className={onSidebarSlotChange ? 'tsf-sidebar-tree' : 'tsf-tree-pane'}
      aria-label="TSF directory tree"
    >
      <div className="tsf-pane-header">
        <span>Archive Tree</span>
        <span className="fw-badge fw-badge-muted">{totalFiles.toLocaleString()}</span>
      </div>
      {treeError && <ErrorBanner message={treeError} />}
      <div className="tsf-tree-scroll">
        <div className="tsf-tree-inner">{renderTreeBranch('', 0)}</div>
      </div>
    </div>
  ), [onSidebarSlotChange, renderTreeBranch, totalFiles, treeError])

  useEffect(() => {
    if (!onSidebarSlotChange) return
    onSidebarSlotChange({
      content: archiveTreePanel,
      widthPx: computeTsfSidebarWidth(expandedDirs),
    })
  }, [onSidebarSlotChange, archiveTreePanel, expandedDirs])

  useEffect(() => {
    if (!onSidebarSlotChange) return
    return () => {
      onSidebarSlotChange(null)
    }
  }, [onSidebarSlotChange])

  return (
    <section className="tsf-explorer" aria-label="Palo Alto TSF Explorer">
      <nav className="report-object-tabs fw-tablist" role="tablist" aria-label="TSF Workbench sections" onKeyDown={tabKeyboard}>
        {([
          ['explorer', 'File Explorer'],
          ['smart_search', 'Smart Search'],
          ['health', 'Health Check'],
          ['evidence', 'Evidence & TAC Bundle'],
          ['logs', 'Log Analyzer & Connections'],
        ] as const).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            aria-selected={workbenchTab === key}
            className={`fw-tab-btn${workbenchTab === key ? ' active' : ''}`}
            onClick={() => setWorkbenchTab(key)}
          >
            {label}
          </button>
        ))}
      </nav>

      {workbenchTab === 'smart_search' ? (
        <TsfSmartSearchPanel sessionId={session.sessionId} onOpenInExplorer={handleJumpToExplorer} />
      ) : workbenchTab === 'health' ? (
        <TsfHealthPanel sessionId={session.sessionId} onOpenInExplorer={handleJumpToExplorer} />
      ) : workbenchTab === 'evidence' ? (
        <TsfEvidencePanel sessionId={session.sessionId} onOpenInExplorer={handleJumpToExplorer} />
      ) : workbenchTab === 'logs' ? (
        <TsfLogAnalyzerPanel sessionId={session.sessionId} />
      ) : (
        <>
      <div className="tsf-toolbar">
        <div className="tsf-mode-group" role="group" aria-label="Search mode">
          <button
            type="button"
            className={`tsf-mode-btn${searchMode === 'filename' ? ' active' : ''}`}
            onClick={() => setSearchMode('filename')}
          >
            Filename
          </button>
          <button
            type="button"
            className={`tsf-mode-btn${searchMode === 'content' ? ' active' : ''}`}
            onClick={() => setSearchMode('content')}
          >
            Content
          </button>
        </div>

        <div className="tsf-search-controls">
          <input
            type="search"
            className="tsf-search-input"
            aria-label="Search TSF archive"
            value={query}
            placeholder={
              searchMode === 'filename'
                ? 'Search filenames (e.g. mp-log, running-config, dp-monitor)…'
                : 'Search inside text files (e.g. error, 10.10.1.1, failover)…'
            }
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') {
                event.preventDefault()
                void runSearch()
              }
            }}
          />
          <Button type="button" onClick={() => void runSearch()} disabled={searching || !query.trim()}>
            {searching ? 'Searching…' : 'Search'}
          </Button>
          {searchResults !== null && (
            <Button type="button" className="text-button" onClick={clearSearch}>
              Clear
            </Button>
          )}
        </div>

        <div className="tsf-status-wrap">
          {session.skippedCount > 0 && (
            <span className="fw-badge fw-badge-muted" title="Files skipped by security screening">
              {session.skippedCount} skipped
            </span>
          )}
          <span className={`fw-badge ${contentReady ? 'fw-badge-allow' : 'fw-badge-info'}`}>
            {contentReady
              ? `Indexed · ${totalFiles.toLocaleString()} files`
              : `Indexing content (${contentPct}%) · ${totalFiles.toLocaleString()} files`}
          </span>
        </div>
      </div>

      {status?.content_error && <ErrorBanner message={status.content_error} />}

      <div className={onSidebarSlotChange ? 'tsf-viewer-wrap' : 'tsf-split'}>
        {!onSidebarSlotChange && (
          <aside className="tsf-tree-pane" aria-label="TSF directory tree">
            <div className="tsf-pane-header">Archive Tree</div>
            {treeError && <ErrorBanner message={treeError} />}
            <div className="tsf-tree-scroll">
              <div className="tsf-tree-inner">{renderTreeBranch('', 0)}</div>
            </div>
          </aside>
        )}

        <div className="tsf-viewer-pane" aria-label="TSF file viewer">
          {viewMode === 'results' && searchResults !== null ? (
            <>
              <div className="tsf-viewer-header">
                <div>
                  <div className="tsf-viewer-path">
                    Search Results ({resultsMode}) — {searchResults.length.toLocaleString()} match(es)
                  </div>
                  <div className="tsf-viewer-meta">Query: &ldquo;{query.trim()}&rdquo;</div>
                </div>
                {fileData && (
                  <Button type="button" className="text-button" onClick={() => setViewMode('viewer')}>
                    Back to file
                  </Button>
                )}
              </div>
              {searchError && <ErrorBanner message={searchError} />}
              {searchResults.length === 0 ? (
                <div className="tsf-empty-state">No matches found.</div>
              ) : (
                <div className="tsf-result-list">
                  {searchResults.map((hit, idx) => (
                    <button
                      key={`${hit.rel_path}:${hit.line_number ?? idx}`}
                      type="button"
                      className="tsf-result-item"
                      onClick={() => void openFile(hit.rel_path, 0, hit.line_number ?? 0)}
                    >
                      <div className="tsf-result-path">
                        {hit.line_number ? `${hit.rel_path}:${hit.line_number}` : hit.rel_path}
                      </div>
                      {(hit.line_text || hit.size_human) && (
                        <div className="tsf-result-snippet">{hit.line_text ?? hit.size_human}</div>
                      )}
                    </button>
                  ))}
                </div>
              )}
            </>
          ) : fileLoading ? (
            <div className="tsf-empty-state">Loading file…</div>
          ) : fileError ? (
            <div className="tsf-empty-state"><ErrorBanner message={fileError} /></div>
          ) : !fileData ? (
            <div className="tsf-empty-state">
              Select a file from the archive tree or search filenames and log contents above.
            </div>
          ) : (
            <>
              <div className="tsf-viewer-header">
                <div>
                  <div className="tsf-viewer-path">{fileData.rel_path}</div>
                  <div className="tsf-viewer-meta">
                    {fileData.success
                      ? `${fileData.size_human} · ${(fileData.total_lines ?? 0).toLocaleString()} lines · Page ${(fileData.page ?? 0) + 1} of ${fileData.total_pages ?? 1}${fileData.truncated ? ' (truncated at 10 MB)' : ''}`
                      : fileData.size_human}
                  </div>
                </div>
                <div className="tsf-viewer-actions">
                  {searchResults !== null && (
                    <Button type="button" className="text-button" onClick={() => setViewMode('results')}>
                      Search results ({searchResults.length})
                    </Button>
                  )}
                  <Button
                    type="button"
                    disabled={downloading}
                    onClick={() => void handleDownload(fileData.rel_path)}
                  >
                    {downloading ? 'Downloading…' : 'Download'}
                  </Button>
                </div>
              </div>

              {downloadStatus && <Toast message={downloadStatus} onDismiss={() => setDownloadStatus('')} />}

              {fileData.success && (
                <div className="tsf-infile-bar">
                  <input
                    type="search"
                    className="tsf-search-input"
                    aria-label="Search inside open file"
                    placeholder="Find in current file (all pages)…"
                    value={inFileQuery}
                    onChange={(e) => setInFileQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault()
                        void runInFileSearch()
                      }
                    }}
                  />
                  <Button
                    type="button"
                    variant="secondary"
                    className="button-compact"
                    disabled={inFileSearching || !inFileQuery.trim()}
                    onClick={() => void runInFileSearch()}
                  >
                    {inFileSearching ? 'Finding…' : 'Find in file'}
                  </Button>
                  {inFileMatches !== null && (
                    <Button
                      type="button"
                      className="text-button"
                      onClick={() => {
                        setInFileQuery('')
                        setInFileMatches(null)
                      }}
                    >
                      Clear ({inFileMatches.length})
                    </Button>
                  )}
                </div>
              )}

              {fileData.success && inFileMatches !== null && inFileMatches.length > 0 && (
                <div className="tsf-infile-hits">
                  {inFileMatches.slice(0, 50).map((hit) => (
                    <button
                      key={hit.line_number}
                      type="button"
                      className="tsf-infile-hit"
                      onClick={() => void openFile(fileData.rel_path, 0, hit.line_number)}
                    >
                      <span className="fw-mono">Line {hit.line_number}:</span> {hit.line_text.slice(0, 120)}
                    </button>
                  ))}
                </div>
              )}

              {!fileData.success ? (
                <div className="tsf-empty-state">
                  {fileData.error || 'This file cannot be previewed.'}
                </div>
              ) : (
                <>
                  <div className="tsf-code-wrap">
                    {(fileData.lines ?? []).map(([lineNo, lineText]) => {
                      const isTarget = highlightLine > 0 && lineNo === highlightLine
                      return (
                        <div
                          key={lineNo}
                          ref={isTarget ? jumpRowRef : undefined}
                          className={`tsf-code-line${isTarget ? ' highlight' : ''}`}
                        >
                          <span className="tsf-line-no">{lineNo}</span>
                          <span className="tsf-line-text">{lineText}</span>
                        </div>
                      )
                    })}
                  </div>

                  {(fileData.total_pages ?? 0) > 1 && (
                    <div className="tsf-pager">
                      <Button
                        type="button"
                        disabled={(fileData.page ?? 0) <= 0}
                        onClick={() => void openFile(fileData.rel_path, (fileData.page ?? 0) - 1, 0)}
                      >
                        ← Previous
                      </Button>
                      <span className="tsf-pager-info">
                        Page {(fileData.page ?? 0) + 1} / {fileData.total_pages}
                      </span>
                      <Button
                        type="button"
                        disabled={(fileData.page ?? 0) >= (fileData.total_pages ?? 1) - 1}
                        onClick={() => void openFile(fileData.rel_path, (fileData.page ?? 0) + 1, 0)}
                      >
                        Next →
                      </Button>
                    </div>
                  )}
                </>
              )}
            </>
          )}
        </div>
      </div>
        </>
      )}
    </section>
  )
}
import './TsfExplorer.css'
