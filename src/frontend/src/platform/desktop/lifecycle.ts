import { getDesktopApi } from './bridge'

export function notifyDesktopBackendReady(): void {
  const api = getDesktopApi()
  if (!api?.backend_api_ready) return
  void api.backend_api_ready().catch(() => undefined)
}

export function subscribeToDesktopReset(onReset: () => void): () => void {
  if (typeof window === 'undefined') return () => undefined
  const webview = (
    window as unknown as {
      chrome?: {
        webview?: {
          addEventListener?: (type: string, listener: (event: { data?: unknown }) => void) => void
          removeEventListener?: (type: string, listener: (event: { data?: unknown }) => void) => void
        }
      }
    }
  ).chrome?.webview
  if (!webview?.addEventListener || !webview?.removeEventListener) return () => undefined
  const onMessage = (event: { data?: unknown }) => {
    if (event?.data === 'reset-workspace') {
      onReset()
    }
  }
  webview.addEventListener('message', onMessage)
  return () => webview.removeEventListener?.('message', onMessage)
}
