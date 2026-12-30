import { getDesktopApi } from './bridge.ts'

const reported = new Set<string>()
let tracingStarted = false

export function markStartupMilestone(name: string): void {
  const api = getDesktopApi()
  if (!api?.startup_trace_enabled || !api.startup_mark || reported.has(name)) return
  reported.add(name)
  try {
    performance.mark(`fwmigrate:${name}`)
  } catch {
    // Performance APIs are optional in embedded and test environments.
  }
  try {
    void api.startup_mark(name).catch(() => undefined)
  } catch {
    // Diagnostics must never interrupt application startup.
  }
}

function startTracing(): void {
  const api = getDesktopApi()
  if (tracingStarted || !api?.startup_trace_enabled || !api.startup_mark) return
  tracingStarted = true
  markStartupMilestone('frontend_runtime_initialized')
  if (typeof PerformanceObserver === 'undefined') return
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

export function initializeStartupTelemetry(): void {
  if (typeof window === 'undefined') return
  // WebView2 installs the native bridge before navigation; retain a readiness fallback.
  if (getDesktopApi()) startTracing()
  else window.addEventListener('pywebviewready', startTracing, { once: true })
}
