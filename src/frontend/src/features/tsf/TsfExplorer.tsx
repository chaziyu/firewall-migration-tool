import { type ReactNode, useCallback, useEffect, useMemo, useState, useDeferredValue } from 'react'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { TabBar } from '../../components/templates/TabBar'
import { TsfFileViewer } from './components/TsfFileViewer'
import { useTsfExplorer } from './hooks/useTsfExplorer'
import { TsfEvidencePanel } from './TsfEvidencePanel'
import { TsfHealthPanel } from './TsfHealthPanel'
import { TsfLogAnalyzerPanel } from './TsfLogAnalyzerPanel'
import { TsfSmartSearchPanel } from './TsfSmartSearchPanel'
import { computeTsfSidebarWidth } from './tsfLayout'
import type {
  TsfSessionInfo,
  TsfStatusResponse,
  TsfTreeResponse,
} from './types'
import { fetchTsfFileList } from './tsfApi'
import './TsfExplorer.css'

function TreeIcon({ kind }: { kind: 'folder' | 'open' | 'file' | 'binary' }) {
  return <svg className="tsf-tree-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {kind === 'folder' ? <path d="M3 7V5h7l3 3h8v12H3z" /> : kind === 'open' ? <path d="M3 19V5h7l3 3h8v4M3 19l4-7h15l-4 7z" /> : <><path d="M5 3h9l5 5v13H5zM14 3v6h5" />{kind === 'file' ? <path d="M8 13h8M8 17h6" /> : <path d="m10 13-2 2 2 2m4-4 2 2-2 2" />}</>}
  </svg>
}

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
  const {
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
  } = useTsfExplorer(session, initialRootTree, initialStatus)

  const [treeQuery, setTreeQuery] = useState('')
  const deferredTreeQuery = useDeferredValue(treeQuery.trim().toLowerCase())
  const [filePaths, setFilePaths] = useState<string[] | null>(null)
  const [filterError, setFilterError] = useState('')
  const [filterLimit, setFilterLimit] = useState(100)
  useEffect(() => {
    if (!deferredTreeQuery || filePaths) return
    const controller = new AbortController()
    void fetchTsfFileList(session.sessionId, controller.signal).then(res => { if (!controller.signal.aborted) setFilePaths(res.files) }).catch(() => { if (!controller.signal.aborted) setFilterError('Unable to load archive paths. Clear the filter to browse.') })
    return () => controller.abort()
  }, [deferredTreeQuery, filePaths, session.sessionId])
  const matchingPaths = useMemo(() => (filePaths ?? []).filter(path => path.toLowerCase().includes(deferredTreeQuery)), [filePaths, deferredTreeQuery])
  const revealFile = useCallback((path: string) => { setTreeQuery(''); handleJumpToExplorer(path) }, [handleJumpToExplorer])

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
                title={subDir}
                aria-expanded={isOpen}
                onKeyDown={event => { if ((event.key === 'ArrowRight' && !isOpen) || (event.key === 'ArrowLeft' && isOpen)) { event.preventDefault(); toggleDir(subDir) } }}
                onClick={() => toggleDir(subDir)}
              >
                <span className="tsf-tree-caret" aria-hidden="true">{isOpen ? '⌄' : '›'}</span>
                <TreeIcon kind={isOpen ? 'open' : 'folder'} />
                <span className="tsf-tree-label">{name}</span>
              </button>
              {isOpen && <div className="tsf-tree-branch" style={{ '--tree-guide-left': `${depth * 14 + 14}px` } as React.CSSProperties}>{renderBranch(subDir, depth + 1)}</div>}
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
              aria-current={selected ? 'true' : undefined}
              onClick={() => handleJumpToExplorer(file.rel_path)}
            >
              <TreeIcon kind={file.is_text ? 'file' : 'binary'} />
              <span className="tsf-tree-label">{file.name}</span>
              <span className="tsf-tree-size">{file.size_human}</span>
            </button>
          )
        })}
      </>
    )
  }, [dirCache, dirLoading, expandedDirs, handleJumpToExplorer, selectedPath, toggleDir])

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
        <div className="tsf-tree-actions"><button type="button" title="Expand loaded folders" aria-label="Expand loaded folders" onClick={expandLoadedTree}>＋</button><button type="button" title="Collapse all folders" aria-label="Collapse all folders" onClick={collapseTree}>−</button></div>
      </div>
      <div className="tsf-tree-filter"><input type="search" aria-label="Filter archive files" placeholder="Filter files…" value={treeQuery} onChange={event => { setTreeQuery(event.target.value); setFilterLimit(100); setFilterError('') }} /></div>
      {treeError && <ErrorBanner message={treeError} />}
      <div className="tsf-tree-scroll" onKeyDown={event => {
        if (!['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return
        const buttons = Array.from(event.currentTarget.querySelectorAll<HTMLButtonElement>('.tsf-tree-node'))
        const index = buttons.indexOf(event.target as HTMLButtonElement)
        if (index < 0) return
        event.preventDefault()
        buttons[event.key === 'Home' ? 0 : event.key === 'End' ? buttons.length - 1 : Math.max(0, Math.min(buttons.length - 1, index + (event.key === 'ArrowDown' ? 1 : -1)))]?.focus()
      }}>
        <div className="tsf-tree-inner">{deferredTreeQuery ? <>
          <p className="tsf-tree-empty">{filterError || (filePaths ? `${matchingPaths.length} matching files` : 'Loading archive paths…')}</p>
          {matchingPaths.slice(0, filterLimit).map(path => <button type="button" key={path} className={`tsf-tree-node tsf-tree-match${selectedPath === path ? ' selected' : ''}`} title={path} onClick={() => revealFile(path)}><TreeIcon kind="file" /><span className="tsf-tree-match-copy"><span className="tsf-tree-label">{path.split('/').pop()}</span><small>{path.split('/').slice(0, -1).join('/') || '/'}</small></span></button>)}
          {matchingPaths.length > filterLimit && <Button type="button" className="text-button" onClick={() => setFilterLimit(n => n + 100)}>Show more</Button>}
        </> : renderTreeBranch('', 0)}</div>
      </div>
    </div>
  ), [onSidebarSlotChange, renderTreeBranch, totalFiles, treeError, treeQuery, deferredTreeQuery, filePaths, matchingPaths, filterLimit, filterError, selectedPath, collapseTree, expandLoadedTree, revealFile])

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
    <section className={`tsf-explorer${workbenchTab === 'explorer' ? ' tsf-explorer-file-mode' : ''}`} aria-label="Palo Alto TSF Explorer">
      <TabBar
        ariaLabel="TSF Workbench sections"
        activeId={workbenchTab}
        onChange={(id) => setWorkbenchTab(id as typeof workbenchTab)}
        tabs={[
          { id: 'explorer', label: 'File Explorer' },
          { id: 'smart_search', label: 'Smart Search' },
          { id: 'health', label: 'Health Check' },
          { id: 'evidence', label: 'Evidence & TAC Bundle' },
          { id: 'logs', label: 'Log Analyzer & Connections' },
        ]}
      />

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
                  if (event.key === 'Enter' && !event.nativeEvent.isComposing && event.nativeEvent.keyCode !== 229) {
                    event.preventDefault()
                    void runSearch()
                  }
                }}
              />
              <Button type="button" variant="secondary" className="button-compact" onClick={() => void runSearch()} disabled={searching || !query.trim()}>
                {searching ? 'Searching…' : 'Search'}
              </Button>
              {(searchResults !== null || searching || searchError !== null) && (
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
              <span className={`fw-badge ${contentReady ? 'fw-badge-muted' : 'fw-badge-info'}`}>
                {contentReady
                  ? `Indexed · ${totalFiles.toLocaleString()} files`
                  : `Indexing content (${contentPct}%) · ${totalFiles.toLocaleString()} files`}
              </span>
            </div>
          </div>

          {status?.content_error && <ErrorBanner message={status.content_error} />}

          <div className={onSidebarSlotChange ? 'tsf-viewer-wrap' : 'tsf-split'}>
            {!onSidebarSlotChange && archiveTreePanel}

            <TsfFileViewer
              viewMode={viewMode}
              setViewMode={setViewMode}
              resultsMode={resultsMode}
              searching={searching}
              searchResults={searchResults}
              resultsQuery={resultsQuery}
              searchError={searchError}
              fileLoading={fileLoading}
              fileError={fileError}
              fileData={fileData}
              downloading={downloading}
              downloadStatus={downloadStatus}
              onDismissDownloadStatus={() => setDownloadStatus('')}
              inFileQuery={inFileQuery}
              onInFileQueryChange={setInFileQuery}
              inFileSearching={inFileSearching}
              inFileMatches={inFileMatches}
              inFileError={inFileError}
              inFileVisibleCount={inFileVisibleCount}
              onShowMoreInFile={() => setInFileVisibleCount((count) => count + 50)}
              highlightLine={highlightLine}
              jumpRowRef={jumpRowRef}
              onOpenFile={(relPath, page, jumpLine) => void openFile(relPath, page, jumpLine)}
              onDownload={(relPath) => void handleDownload(relPath)}
              onRunInFileSearch={() => void runInFileSearch()}
              onClearInFileSearch={clearInFileSearch}
            />
          </div>
        </>
      )}
    </section>
  )
}
