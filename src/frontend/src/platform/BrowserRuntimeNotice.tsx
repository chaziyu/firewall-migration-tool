import { useEffect, useState, useSyncExternalStore } from 'react'
import { AlertBox } from '../components/common/AlertBox'
import { Button } from '../components/common/Button'

type RuntimeStatus = 'starting' | 'ready' | 'failed' | 'timeout' | 'unresponsive'
const runtimeStatus = () => (globalThis as { fwmigrateBrowserRuntimeStatus?: () => RuntimeStatus }).fwmigrateBrowserRuntimeStatus?.() ?? 'ready'
const subscribe = (listener: () => void) => {
  window.addEventListener('fwmigrate:browser-runtime-status', listener)
  return () => window.removeEventListener('fwmigrate:browser-runtime-status', listener)
}

export function BrowserRuntimeNotice({ onRestart }: { onRestart: () => void }) {
  const status = useSyncExternalStore(subscribe, runtimeStatus, runtimeStatus)
  const [discarded, setDiscarded] = useState(() => (document as Document & { wasDiscarded?: boolean }).wasDiscarded === true)
  const [assetFailed, setAssetFailed] = useState(false)
  const [newBuild, setNewBuild] = useState<string | null>(null)
  const [dismissedBuild, setDismissedBuild] = useState<string | null>(null)
  useEffect(() => {
    const onPreload = () => setAssetFailed(true)
    // Do not cancel Vite's rejection: the view boundary must receive it.
    window.addEventListener('vite:preloadError', onPreload)
    let lastCheck = 0
    let controller: AbortController | null = null
    const check = () => {
      if (document.hidden || Date.now() - lastCheck < 60_000 || !import.meta.env.VITE_BROWSER_BUILD) return
      lastCheck = Date.now()
      controller?.abort()
      const request = new AbortController()
      controller = request
      const timer = window.setTimeout(() => request.abort(), 5000)
      void fetch(new URL('./version.json', document.baseURI), { cache: 'no-store', credentials: 'omit', redirect: 'error', signal: request.signal })
        .then(response => response.ok ? response.json() : null)
        .then(data => {
          if (!request.signal.aborted && typeof data?.buildId === 'string' && data.buildId !== import.meta.env.VITE_BROWSER_BUILD) setNewBuild(data.buildId)
        }).catch(() => {}).finally(() => window.clearTimeout(timer))
    }
    document.addEventListener('visibilitychange', check)
    const onPageShow = (event: PageTransitionEvent) => { if (event.persisted) check() }
    window.addEventListener('pageshow', onPageShow)
    return () => {
      controller?.abort()
      window.removeEventListener('vite:preloadError', onPreload)
      document.removeEventListener('visibilitychange', check)
      window.removeEventListener('pageshow', onPageShow)
    }
  }, [])
  const updateAvailable = newBuild !== null && newBuild !== dismissedBuild
  return <>
    {discarded && <AlertBox compact className="ui-workspace-notice" tone="info" title="Previous workspace released by the browser" onDismiss={() => setDiscarded(false)}>
      <p>Re-select your configuration. Configuration data is kept in memory only.</p>
    </AlertBox>}
    {(assetFailed || updateAvailable) && <AlertBox compact className="ui-workspace-notice" tone={assetFailed ? 'warn' : 'info'} title={assetFailed ? 'Application file unavailable' : 'Update available.'}
      onDismiss={assetFailed ? undefined : () => setDismissedBuild(newBuild)}
      actions={<Button type="button" variant="secondary" size="compact" onClick={() => window.location.reload()}>Reload</Button>}>
      <p>{assetFailed ? 'Some views may not open. ' : ''}Reloading clears the current workspace.</p>
    </AlertBox>}
    {status !== 'ready' && status !== 'starting' && <AlertBox compact className="ui-workspace-notice" tone="warn" title="Local processing engine interrupted"
      actions={<Button type="button" variant="secondary" size="compact" onClick={onRestart}>Restart engine</Button>}>
      <p>{status === 'timeout' ? 'Operation timed out. ' : status === 'unresponsive' ? 'The engine may still be busy. ' : 'The engine is unavailable. '}Restarting preserves the loaded report; archive sessions and generated artifacts may need to be reopened or regenerated.</p>
    </AlertBox>}
  </>
}
