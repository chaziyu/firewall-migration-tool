export type WorkspaceMode = 'report' | 'collect' | 'migration' | 'sanitize' | 'portable_cli'

const ALL_WORKSPACE_MODES: Array<{ id: WorkspaceMode; label: string; badge?: string }> = [
  { id: 'report', label: 'Read Config' },
  { id: 'collect', label: 'Live Collect' },
  { id: 'migration', label: 'Convert Config' },
  { id: 'sanitize', label: 'Sanitize Config' },
  { id: 'portable_cli', label: 'Portable CLI' },
]

// Static builds support offline configuration processing only.
export const WORKSPACE_MODES = import.meta.env.VITE_BROWSER_RUNTIME === '1'
  ? ALL_WORKSPACE_MODES.filter(mode => mode.id !== 'collect')
  : ALL_WORKSPACE_MODES
