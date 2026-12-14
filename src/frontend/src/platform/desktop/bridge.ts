import type { PyWebViewApi } from './contracts'

export function isDesktopApp(): boolean {
  return typeof window !== 'undefined' && Boolean(window.pywebview)
}

export function getDesktopApi(): PyWebViewApi | undefined {
  return typeof window !== 'undefined' ? window.pywebview?.api : undefined
}
