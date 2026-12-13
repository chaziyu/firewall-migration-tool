const reported = new Set()

/** @param {string} name */
export function markStartupMilestone(name) {
  if (reported.has(name)) return
  reported.add(name)
  try {
    performance.mark(`fwmigrate:${name}`)
  } catch {
    // Performance APIs are optional in embedded and test environments.
  }
  const api = typeof window === 'undefined' ? undefined : window.pywebview?.api
  if (api?.startup_trace_enabled && api.startup_mark) void api.startup_mark(name).catch(() => undefined)
}

if (typeof window !== 'undefined' && typeof PerformanceObserver !== 'undefined') {
  try {
    const observer = new PerformanceObserver((entries) => {
      if (entries.getEntries().some((entry) => entry.name === 'first-contentful-paint')) {
        markStartupMilestone('first_paint')
        observer.disconnect()
      }
    })
    observer.observe({ type: 'paint', buffered: true })
  } catch {
    // Paint timing is not exposed by every WebView2 runtime.
  }
}
