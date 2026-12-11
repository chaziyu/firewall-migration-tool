import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './components/layout/AppShell.css'
import { DesktopStartupGate } from './DesktopStartupGate.tsx'
import { initDesktopRuntime, isDesktopApp } from './utils/desktop'
import { blockDesktopHttpFallback } from './api/transports/ipc.ts'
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
if (isDesktopApp()) blockDesktopHttpFallback()

createRoot(document.getElementById('root')!).render(
  <StrictMode><DesktopStartupGate /></StrictMode>,
)
