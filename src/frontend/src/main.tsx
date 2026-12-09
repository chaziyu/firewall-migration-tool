import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './components/layout/AppShell.css'
import App from './App.tsx'
import { initDesktopRuntime } from './utils/desktop'
import './components/layout/UpdateChecker.css'
import './features/chat/ConfigChatWidget.css'
import './features/report/SecurityAuditPanel.css'
import './features/report/SourceReport.css'
import './features/report/Overview.css'
import './features/report/PmLookupPanel.css'
import './features/report/QuickSearchModal.css'
import './features/report/VpnInspectorView.css'
import './features/report/SingletonPropertyGrid.css'
import './features/report/ReportTabs.css'
import './features/report/WhereUsedPanel.css'
import './features/report/simulatorsAndDiff.css'
import './features/report/SslToIpsecPanel.css'
import './features/tsf/TsfExplorer.css'

initDesktopRuntime()

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
