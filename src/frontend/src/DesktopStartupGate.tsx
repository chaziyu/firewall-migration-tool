import { useEffect, useState } from 'react'
import App from './App'
import { AppLayout } from './components/layout/AppLayout'
import { Button } from './components/common/Button'
import { activateDesktopIpcTransportFromNative } from './api/transports/ipc.ts'
import { isDesktopApp } from './utils/desktop'

type StartupState = { status: 'starting' } | { status: 'ready' } | { status: 'error'; message: string }

export function DesktopStartupGate() {
  const [state, setState] = useState<StartupState>({ status: isDesktopApp() ? 'starting' : 'ready' })
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    if (!isDesktopApp() || state.status !== 'starting') return
    let active = true
    void activateDesktopIpcTransportFromNative().then((ready) => {
      if (!ready) throw new Error('This desktop backend does not support the required IPC features.')
      if (active) setState({ status: 'ready' })
    }).catch((error: unknown) => {
      if (active) setState({ status: 'error', message: error instanceof Error ? error.message : 'Desktop backend could not start.' })
    })
    return () => { active = false }
  }, [attempt, state.status])

  if (state.status === 'ready') {
    return <App />
  }

  return <StartupView
    status={state.status}
    message={state.status === 'error' ? state.message : undefined}
    onRetry={() => {
      setState({ status: 'starting' })
      setAttempt((value) => value + 1)
    }}
  />
}

function StartupView({ status, message, onRetry }: {
  status: 'starting' | 'error'
  message?: string
  onRetry?: () => void
}) {
  return <AppLayout
    page={{ title: 'Firewall Migration Tool', description: 'Inspect firewall configurations and migration readiness.' }}
    theme="light"
    onNewWorkspace={() => {}}
    resetting={false}
    onToggleTheme={() => {}}
  >
    <section className="panel" role={status === 'error' ? 'alert' : 'status'} aria-live="polite">
      <h2>{status === 'error' ? 'Desktop backend could not start' : 'Initializing desktop backend…'}</h2>
      {status === 'error'
        ? <><p>{message}</p><Button type="button" onClick={onRetry}>Retry</Button></>
        : <p>Preparing your workspace.</p>}
    </section>
  </AppLayout>
}
