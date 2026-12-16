import { type ReactNode, useCallback, useEffect, useMemo } from 'react'
import { Button } from '../../components/common/Button'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { ScrollableStrip } from '../../components/common/ScrollableStrip'
import { tabKeyboard } from '../../components/common/tabKeyboard'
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
import './TsfExplorer.css'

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
    runSearch,
    handleJumpToExplorer,
    runInFileSearch,
    clearSearch,
    clearInFileSearch,
    handleDownload,
  } = useTsfExplorer(session, initialRootTree, initialStatus)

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
      <ScrollableStrip activeKey={workbenchTab} className="report-object-tabs fw-tablist" role="tablist" aria-label="TSF Workbench sections" onKeyDown={tabKeyboard}>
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
      </ScrollableStrip>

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
              <Button type="button" onClick={() => void runSearch()} disabled={searching || !query.trim()}>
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
