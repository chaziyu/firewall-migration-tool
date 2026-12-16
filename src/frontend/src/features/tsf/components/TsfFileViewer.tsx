import { useState, useRef, useLayoutEffect, type RefObject } from 'react'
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
  const [wrap, setWrap] = useState(false)
  const [line, setLine] = useState('')
  const [copyStatus, setCopyStatus] = useState('')
  const codeRef = useRef<HTMLDivElement>(null)
  const findRef = useRef<HTMLInputElement>(null)
  const lineRef = useRef<HTMLInputElement>(null)
  useLayoutEffect(() => {
    if (!highlightLine && codeRef.current) codeRef.current.scrollTop = 0
  }, [fileData?.rel_path, fileData?.page, fileLoading, highlightLine])
  const jump = () => {
    const target = Number(line)
    if (fileData?.success && Number.isInteger(target) && target > 0 && target <= (fileData.total_lines ?? 0)) onOpenFile(fileData.rel_path, 0, target)
  }
  return (
    <div className="tsf-viewer-pane" aria-label="TSF file viewer" onKeyDown={event => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'f' && findRef.current) { event.preventDefault(); findRef.current.focus() }
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'g' && lineRef.current) { event.preventDefault(); lineRef.current.focus() }
    }}>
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
              <div className="tsf-viewer-path" title={fileData.rel_path}>{fileData.rel_path.split('/').pop()}</div>
              <div className="tsf-viewer-meta tsf-parent-path" title={fileData.rel_path}>{fileData.rel_path.split('/').slice(0, -1).join('/') || '/'}</div>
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
                variant="secondary"
                className="button-compact"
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
                ref={findRef}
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
              <form className="tsf-jump-form" onSubmit={event => { event.preventDefault(); jump() }}>
                <input ref={lineRef} type="number" min={1} max={fileData.total_lines ?? 1} placeholder="Line" aria-label="Go to line number" value={line} onChange={event => setLine(event.target.value)} />
                <Button type="submit" variant="secondary" className="button-compact" disabled={!line || Number(line) < 1 || Number(line) > (fileData.total_lines ?? 0)}>Go</Button>
              </form>
              <Button type="button" variant="secondary" className="button-compact" aria-pressed={wrap} onClick={() => setWrap(value => !value)}>{wrap ? 'Unwrap' : 'Wrap'}</Button>
              <Button type="button" variant="secondary" className="button-compact" onClick={() => {
                const text = (fileData.lines ?? []).map(([, value]) => value).join('\n')
                void navigator.clipboard.writeText(text).then(() => setCopyStatus('Page copied'), () => setCopyStatus('Copy unavailable; select text manually.'))
              }}>Copy page</Button>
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

          {copyStatus && <Toast message={copyStatus} onDismiss={() => setCopyStatus('')} />}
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
              <div ref={codeRef} className={`tsf-code-wrap${wrap ? ' tsf-code-wrapped' : ''}`} tabIndex={0} aria-label="File content">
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

              <div className="tsf-pager tsf-file-pager">
                  <span className="tsf-pager-range">{fileData.lines?.length ? `Lines ${fileData.lines[0][0].toLocaleString()}–${fileData.lines[fileData.lines.length - 1][0].toLocaleString()} of ${(fileData.total_lines ?? 0).toLocaleString()}` : 'No lines'}</span>
                  <Button type="button" variant="secondary" className="button-compact" disabled={(fileData.page ?? 0) <= 0} onClick={() => onOpenFile(fileData.rel_path, 0, 0)}>First</Button>
                  <Button
                    type="button"
                    variant="secondary"
                    className="button-compact"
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
                    variant="secondary"
                    className="button-compact"
                    disabled={(fileData.page ?? 0) >= (fileData.total_pages ?? 1) - 1}
                    onClick={() => onOpenFile(fileData.rel_path, (fileData.page ?? 0) + 1, 0)}
                  >
                    Next →
                  </Button>
                  <Button type="button" variant="secondary" className="button-compact" disabled={(fileData.page ?? 0) >= (fileData.total_pages ?? 1) - 1} onClick={() => onOpenFile(fileData.rel_path, (fileData.total_pages ?? 1) - 1, 0)}>Last</Button>
                </div>
            </>
          )}
        </>
      )}
    </div>
  )
}

;(TsfFileViewer as { __tsfExpandable?: boolean }).__tsfExpandable = true
