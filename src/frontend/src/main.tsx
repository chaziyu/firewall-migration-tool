import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './components/layout/AppShell.css'
import App from './App.tsx'
import { initDesktopRuntime } from './platform/desktop/guards'
import { markStartupMilestone } from './utils/startupTelemetry.js'
import { initializePreferences } from './storage/preferencesStore'
import './components/layout/UpdateChecker.css'

initDesktopRuntime()
markStartupMilestone('frontend_runtime_initialized')

void initializePreferences().finally(() => {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <App />
    </StrictMode>,
  )
})
