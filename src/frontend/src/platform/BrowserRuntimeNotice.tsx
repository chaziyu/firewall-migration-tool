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
  const [newBuild, setNewBuild] = useState(false)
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
          if (!request.signal.aborted && typeof data?.buildId === 'string' && data.buildId !== import.meta.env.VITE_BROWSER_BUILD) setNewBuild(true)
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
  return <>
    {discarded && <AlertBox tone="info" title="Previous workspace released by the browser">
      <p>Re-select your configuration to continue. Firewall configuration data is kept in memory only.</p>
      <Button type="button" variant="text" size="compact" onClick={() => setDiscarded(false)}>Dismiss</Button>
    </AlertBox>}
    {(assetFailed || newBuild) && <AlertBox tone="warn" title={assetFailed ? 'Application file unavailable' : 'New web edition available'}>
      <p>{assetFailed ? 'Some views may not open.' : 'Continue using this version or reload when ready.'} Reloading clears the current in-memory workspace.</p>
      <Button type="button" variant="secondary" size="compact" onClick={() => window.location.reload()}>Reload application</Button>
    </AlertBox>}
    {status !== 'ready' && status !== 'starting' && <AlertBox tone="warn" title="Local processing engine interrupted">
      <p>{status === 'timeout' ? 'A local operation exceeded its foreground time limit. ' : status === 'unresponsive' ? 'The local engine has not responded; it may still be busy. ' : 'The local engine is unavailable. '}Your current report remains in memory if the page is still active. Restart the engine to retry processing. Archive sessions and generated artifacts may need to be reopened or regenerated.</p>
      <Button type="button" variant="secondary" size="compact" onClick={onRestart}>Restart engine</Button>
    </AlertBox>}
  </>
}
