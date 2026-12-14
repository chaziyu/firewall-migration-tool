import type { RefObject } from 'react'
import { Button } from '../../../components/common/Button'
import { ErrorBanner } from '../../../components/common/ErrorBanner'
import { Toast } from '../../../components/common/Toast'
import type { TsfFileResponse, TsfSearchResult } from '../types'
import type { SearchMode } from '../hooks/useTsfExplorer'

interface TsfFileViewerProps {
  viewMode: 'viewer' | 'results'
  setViewMode: (mode: 'viewer' | 'results') => void
  resultsMode: SearchMode
  searching: boolean
  searchResults: TsfSearchResult[] | null
  resultsQuery: string
  searchError: string | null
  fileLoading: boolean
  fileError: string | null
  fileData: TsfFileResponse | null
  downloading: boolean
  downloadStatus: string
  onDismissDownloadStatus: () => void
  inFileQuery: string
  onInFileQueryChange: (val: string) => void
  inFileSearching: boolean
  inFileMatches: { line_number: number; line_text: string }[] | null
  inFileError: string | null
  inFileVisibleCount: number
  onShowMoreInFile: () => void
  highlightLine: number
  jumpRowRef: RefObject<HTMLDivElement | null>
  onOpenFile: (relPath: string, page?: number, jumpLine?: number) => void
  onDownload: (relPath: string) => void
  onRunInFileSearch: () => void
  onClearInFileSearch: () => void
}

export function TsfFileViewer({
  viewMode,
  setViewMode,
  resultsMode,
  searching,
  searchResults,
  resultsQuery,
  searchError,
  fileLoading,
  fileError,
  fileData,
  downloading,
  downloadStatus,
  onDismissDownloadStatus,
  inFileQuery,
  onInFileQueryChange,
  inFileSearching,
  inFileMatches,
  inFileError,
  inFileVisibleCount,
  onShowMoreInFile,
  highlightLine,
  jumpRowRef,
  onOpenFile,
  onDownload,
  onRunInFileSearch,
  onClearInFileSearch,
}: TsfFileViewerProps) {
  return (
    <div className="tsf-viewer-pane" aria-label="TSF file viewer">
      {viewMode === 'results' ? (
        <>
          <div className="tsf-viewer-header">
            <div>
              <div className="tsf-viewer-path">
                Search Results ({resultsMode}) — {searching ? 'Searching…' : `${(searchResults?.length ?? 0).toLocaleString()} match(es)`}
              </div>
              <div className="tsf-viewer-meta">Query: &ldquo;{resultsQuery}&rdquo;</div>
            </div>
            {fileData && (
              <Button type="button" className="text-button" onClick={() => setViewMode('viewer')}>
                Back to file
              </Button>
            )}
          </div>
          {searching ? <div className="tsf-empty-state" role="status">Searching archive…</div> : searchError ? <ErrorBanner message={searchError} /> : (searchResults ?? []).length === 0 ? (
            <div className="tsf-empty-state">No matches found.</div>
          ) : (
            <div className="tsf-result-list">
              {(searchResults ?? []).map((hit, idx) => (
                <button
                  key={`${hit.rel_path}:${hit.line_number ?? idx}`}
                  type="button"
                  className="tsf-result-item"
                  onClick={() => onOpenFile(hit.rel_path, 0, hit.line_number ?? 0)}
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
                onClick={() => onDownload(fileData.rel_path)}
              >
                {downloading ? 'Downloading…' : 'Download'}
              </Button>
            </div>
          </div>

          {downloadStatus && <Toast message={downloadStatus} onDismiss={onDismissDownloadStatus} />}

          {fileData.success && (
            <div className="tsf-infile-bar">
              <input
                type="search"
                className="tsf-search-input"
                aria-label="Search inside open file"
                placeholder="Find in current file (all pages)…"
                value={inFileQuery}
                onChange={(e) => onInFileQueryChange(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && !e.nativeEvent.isComposing && e.nativeEvent.keyCode !== 229) {
                    e.preventDefault()
                    onRunInFileSearch()
                  }
                }}
              />
              <Button
                type="button"
                variant="secondary"
                className="button-compact"
                disabled={inFileSearching || !inFileQuery.trim()}
                onClick={onRunInFileSearch}
              >
                {inFileSearching ? 'Finding…' : 'Find in file'}
              </Button>
              {inFileMatches !== null && (
                <Button
                  type="button"
                  className="text-button"
                  onClick={onClearInFileSearch}
                >
                  Clear ({inFileMatches.length})
                </Button>
              )}
            </div>
          )}

          {inFileError && <ErrorBanner message={inFileError} />}
          {fileData.success && inFileMatches !== null && inFileMatches.length === 0 && !inFileError && (
            <div className="tsf-empty-state">No matches found in this file.</div>
          )}
          {fileData.success && inFileMatches !== null && inFileMatches.length > 0 && (
            <div className="tsf-infile-hits" aria-label="Matches in current file">
              <p role="status" className="tsf-viewer-meta">
                Showing {Math.min(inFileVisibleCount, inFileMatches.length).toLocaleString()} of {inFileMatches.length.toLocaleString()} returned matches.
                {inFileMatches.length >= 200 ? ' The search is limited to the first 200 matches.' : ''}
              </p>
              {inFileMatches.slice(0, inFileVisibleCount).map((hit) => (
                <button
                  key={hit.line_number}
                  type="button"
                  className="tsf-infile-hit"
                  onClick={() => onOpenFile(fileData.rel_path, 0, hit.line_number)}
                >
                  <span className="fw-mono">Line {hit.line_number}:</span> {hit.line_text.slice(0, 120)}
                </button>
              ))}
              {inFileVisibleCount < inFileMatches.length && (
                <Button type="button" className="text-button" onClick={onShowMoreInFile}>
                  Show 50 more matches
                </Button>
              )}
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
                    onClick={() => onOpenFile(fileData.rel_path, (fileData.page ?? 0) - 1, 0)}
                  >
                    ← Previous
                  </Button>
                  <span className="tsf-pager-info">
                    Page {(fileData.page ?? 0) + 1} / {fileData.total_pages}
                  </span>
                  <Button
                    type="button"
                    disabled={(fileData.page ?? 0) >= (fileData.total_pages ?? 1) - 1}
                    onClick={() => onOpenFile(fileData.rel_path, (fileData.page ?? 0) + 1, 0)}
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
  )
}

;(TsfFileViewer as { __tsfExpandable?: boolean }).__tsfExpandable = true
