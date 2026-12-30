import { isDesktopApp } from './bridge'

let desktopGuardsCleanup: (() => void) | null = null

function isBlockedDesktopShortcut(event: KeyboardEvent): boolean {
  const key = event.key.toLowerCase()
  const ctrl = event.ctrlKey || event.metaKey
  if (event.key === 'F5' || event.key === 'F12') return true
  if (event.altKey && (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) return true
  if (!ctrl) return false
  if (key === 'r' || key === 'p' || key === 'u' || key === 's') return true
  if (event.shiftKey && (key === 'i' || key === 'j' || key === 'c')) return true
  return false
}

function installDesktopGuards(): () => void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return () => { }
  document.documentElement.dataset.desktop = 'true'

  const onDragOver = (event: DragEvent) => {
    event.preventDefault()
    const inDropzone = event.target instanceof Element && Boolean(event.target.closest('.dropzone'))
    if (!inDropzone && event.dataTransfer) {
      event.dataTransfer.dropEffect = 'none'
    }
  }

  const onDrop = (event: DragEvent) => {
    event.preventDefault()
  }

  const onKeyDown = (event: KeyboardEvent) => {
    if (isBlockedDesktopShortcut(event)) {
      event.preventDefault()
    }
  }

  // Native WebView2 handles restricted context menus (cut/copy/paste/selectAll).
  window.addEventListener('dragover', onDragOver)
  window.addEventListener('drop', onDrop)
  window.addEventListener('keydown', onKeyDown)

  return () => {
    delete document.documentElement.dataset.desktop
    window.removeEventListener('dragover', onDragOver)
    window.removeEventListener('drop', onDrop)
    window.removeEventListener('keydown', onKeyDown)
  }
}

export function initDesktopRuntime(): () => void {
  if (typeof window === 'undefined') return () => { }
  if (desktopGuardsCleanup) return desktopGuardsCleanup

  const activate = () => {
    if (!desktopGuardsCleanup && isDesktopApp()) {
      desktopGuardsCleanup = installDesktopGuards()
    }
  }

  activate()
  const onReady = () => activate()
  window.addEventListener('pywebviewready', onReady)

  return () => {
    window.removeEventListener('pywebviewready', onReady)
    if (desktopGuardsCleanup) {
      desktopGuardsCleanup()
      desktopGuardsCleanup = null
    }
  }
}
