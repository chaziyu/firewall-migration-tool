import { useUpdater } from './useUpdater'
import './UpdateChecker.css'

export function UpdateChecker({ collapsed = false }: { collapsed?: boolean }) {
  const { state, check, download, cancel, install, version, canCancel } = useUpdater()
  if (collapsed) return null

  const busy = state.phase === 'checking' || state.phase === 'downloading' || state.phase === 'installing'
  const release = state.release
  const error = 'error' in state ? state.error : undefined
  const showUpdate = state.phase === 'available' || state.phase === 'downloading' || state.phase === 'ready' || state.phase === 'installing'
  const checkLabel = state.phase === 'checking' ? 'Checking...' : state.phase === 'up-to-date' ? 'Up to date ✓' : state.phase === 'error' ? 'Check failed' : 'Check update'

  return (
    <div className="fw-sidebar-footer">
      <div className="fw-sidebar-version">
        <span>{version ? `v${version}` : ''}</span>
        <button type="button" className="fw-update-check-link" disabled={busy || state.phase === 'ready'} title="Check for a newer version" onClick={() => void check()}>
          {checkLabel}
        </button>
      </div>
      {state.phase === 'error' && <div className="fw-update-error" role="status">{error}</div>}
      {showUpdate && release && (
        <div className="fw-update-box" role="status">
          <div className="fw-update-title">
            {'message' in state && state.message ? state.message : `Update v${release.latest_version || ''} available`}
          </div>
          {error && <div className="fw-update-error">{error}</div>}
          {state.phase === 'downloading' && <div className="fw-update-message">{state.progress}% downloaded</div>}
          <div className="fw-update-actions">
            {state.phase === 'available' && (release.can_auto_install
              ? <button type="button" className="fw-update-action-btn" onClick={() => void download()}>{error ? 'Retry Update' : 'Download Update'}</button>
              : release.release_url && <a className="fw-update-action-btn" href={release.release_url} target="_blank" rel="noopener noreferrer">Download Release</a>)}
            {state.phase === 'downloading' && <>
              <button type="button" className="fw-update-action-btn" disabled>Downloading…</button>
              {canCancel && <button type="button" className="fw-update-action-btn" onClick={() => void cancel()}>Cancel Download</button>}
            </>}
            {state.phase === 'ready' && <button type="button" className="fw-update-action-btn" onClick={() => void install()}>Install Update</button>}
            {state.phase === 'installing' && <button type="button" className="fw-update-action-btn" disabled>Installing...</button>}
          </div>
        </div>
      )}
    </div>
  )
}
