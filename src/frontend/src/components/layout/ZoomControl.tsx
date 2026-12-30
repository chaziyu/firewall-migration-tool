import { useEffect, useState } from 'react'
import { getDesktopApi, isDesktopApp } from '../../platform/desktop/bridge'
import { preferences, resetPreference, updatePreferences } from '../../storage/preferencesStore'

const DEFAULT_ZOOM = 100
const MIN_ZOOM = 70
const MAX_ZOOM = 150
const ZOOM_STEP = 10

function clampZoom(value: number): number {
  return Math.min(MAX_ZOOM, Math.max(MIN_ZOOM, Math.round(value / ZOOM_STEP) * ZOOM_STEP))
}

function readInitialZoom(): number {
  const saved = preferences().zoom
  return typeof saved === 'number' && Number.isFinite(saved) ? clampZoom(saved) : DEFAULT_ZOOM
}

export function ZoomControl({
  collapsed = false,
  bindShortcuts = true,
  className = '',
}: {
  collapsed?: boolean
  bindShortcuts?: boolean
  className?: string
} = {}) {
  const desktop = isDesktopApp()
  const [zoom, setZoom] = useState<number>(readInitialZoom)

  useEffect(() => {
    if (!desktop) return
    const api = getDesktopApi()
    void api?.set_zoom?.(zoom)
    if (zoom === DEFAULT_ZOOM) void resetPreference('zoom')
    else void updatePreferences({ zoom })
  }, [desktop, zoom])

  useEffect(() => {
    if (!desktop || !bindShortcuts) return
    const onKeyDown = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.altKey) return
      if (event.key === '=' || event.key === '+') {
        event.preventDefault()
        setZoom((current) => clampZoom(current + ZOOM_STEP))
      } else if (event.key === '-' || event.key === '_') {
        event.preventDefault()
        setZoom((current) => clampZoom(current - ZOOM_STEP))
      } else if (event.key === '0') {
        event.preventDefault()
        setZoom(DEFAULT_ZOOM)
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [desktop, bindShortcuts])

  // Web modes use native browser zoom. Desktop EXE uses native WebView2 zoom controls.
  if (collapsed || !desktop) return null

  return (
    <div className={className ? `zoom-control ${className}` : 'zoom-control'} role="group" aria-label="Page zoom">
      <button
        type="button"
        className="secondary-button zoom-step"
        onClick={() => setZoom((current) => clampZoom(current - ZOOM_STEP))}
        disabled={zoom <= MIN_ZOOM}
        aria-label="Zoom out"
        title="Zoom out (Ctrl+-)"
      >
        −
      </button>
      <button
        type="button"
        className="secondary-button zoom-reset"
        onClick={() => setZoom(DEFAULT_ZOOM)}
        disabled={zoom === DEFAULT_ZOOM}
        aria-label={`Page zoom ${zoom}%, click to reset to ${DEFAULT_ZOOM}%`}
        title={`Reset zoom to ${DEFAULT_ZOOM}% (Ctrl+0)`}
      >
        {zoom}%
      </button>
      <button
        type="button"
        className="secondary-button zoom-step"
        onClick={() => setZoom((current) => clampZoom(current + ZOOM_STEP))}
        disabled={zoom >= MAX_ZOOM}
        aria-label="Zoom in"
        title="Zoom in (Ctrl+=)"
      >
        +
      </button>
    </div>
  )
}
