import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './components/layout/AppShell.css'
import App from './App.tsx'
import { initDesktopRuntime } from './platform/desktop/guards'
import { markStartupMilestone } from './utils/startupTelemetry.js'
import { initializePreferences } from './storage/preferencesStore'
import './components/layout/UpdateChecker.css'

// The loopback launcher supplies a fresh capability via a URL fragment, never
// in a query string or server log. Keep it only in this browser tab.
const localAiMatch = /^#(fw-local-ai|fw-lan-ctc|fw-lan-ctc-host)=([A-Za-z0-9_-]{43})$/.exec(window.location.hash)
if (localAiMatch) {
  try {
    if (localAiMatch[1] === "fw-lan-ctc") sessionStorage.removeItem("fw-lan-ctc-host")
    if (localAiMatch[1] === "fw-lan-ctc-host") sessionStorage.removeItem("fw-lan-ctc")
    sessionStorage.setItem(localAiMatch[1], localAiMatch[2])
  } catch {
    // AI persistence remains unavailable if browser storage is blocked.
  } finally {
    window.history.replaceState(null, '', window.location.pathname + window.location.search)
  }
}

initDesktopRuntime()
markStartupMilestone('frontend_runtime_initialized')

void initializePreferences().finally(() => {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
})
