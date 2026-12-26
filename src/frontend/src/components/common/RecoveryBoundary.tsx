import { Component, type ReactNode } from 'react'
import { AlertBox } from './AlertBox'
import { Button } from './Button'

type State = { failed: boolean; assetFailure: boolean }

export class RecoveryBoundary extends Component<{ children: ReactNode }, State> {
  state: State = { failed: false, assetFailure: false }

  static getDerivedStateFromError(error: unknown): State {
    const message = error instanceof Error ? error.message : ''
    return { failed: true, assetFailure: /dynamically imported module|loading chunk|module script|importing a module script|preload css/i.test(message) }
  }

  render() {
    if (!this.state.failed) return this.props.children
    return <AlertBox tone="danger" title="Workspace view interrupted">
      <p>{this.state.assetFailure
        ? 'A required application file could not load. The application may have been updated. Reloading clears the current in-memory workspace.'
        : 'This view encountered an error. Retry the view, or reload the application if the problem continues. Reloading clears the current in-memory workspace.'}</p>
      <div className="fw-landing-actions">
        {!this.state.assetFailure && <Button type="button" variant="secondary" size="compact" onClick={() => this.setState({ failed: false, assetFailure: false })}>Retry view</Button>}
        <Button type="button" variant="secondary" size="compact" onClick={() => window.location.reload()}>Reload application</Button>
      </div>
    </AlertBox>
  }
}
