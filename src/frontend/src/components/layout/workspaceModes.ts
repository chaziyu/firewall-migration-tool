export type WorkspaceMode = 'report' | 'collect' | 'migration' | 'sanitize' | 'portable_cli'

export const WORKSPACE_MODES: Array<{ id: WorkspaceMode; label: string; badge?: string }> = [
  { id: 'report', label: 'Read Config' },
  { id: 'collect', label: 'Live Collect' },
  { id: 'migration', label: 'Convert Config' },
  { id: 'sanitize', label: 'Sanitize Config' },
  { id: 'portable_cli', label: 'Portable CLI' },
]
