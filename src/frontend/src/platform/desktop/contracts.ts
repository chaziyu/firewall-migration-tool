export interface DesktopSaveResult {
  saved: boolean
  cancelled?: boolean
  path?: string
  filename?: string
  error?: string
}

export interface DesktopTransferResult {
  token: string
  size: number
  error?: string
}

export interface NativeTaskEvent {
  task_id: string
  kind: string
  state: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
  phase?: string
  completed?: number
  total?: number
  message?: string
  cancellable?: boolean
}

export interface DesktopOpenResult {
  selected: boolean
  cancelled?: boolean
  filename?: string
  content_base64?: string
  download_url?: string
  fmc_file_token?: string
  error?: string
}

export interface DesktopUpdateResult {
  ok: boolean
  message?: string
  error?: string
  staged?: boolean
  attempt_id?: string
}

export interface DesktopUpdateCheckResult {
  mode: 'desktop'
  checked: boolean
  current_version: string
  latest_version?: string
  update_available: boolean
  release_url?: string
  release_notes?: string
  can_auto_install: boolean
  native_update_staging?: boolean
  install_method?: 'installer' | null
  error?: string
}

export interface PyWebViewApi {
  app_version?: string
  startup_trace_enabled?: boolean
  get_preferences?: () => Promise<unknown>
  update_preferences?: (patch: Record<string, unknown>) => Promise<boolean>
  reset_preference?: (key: string) => Promise<boolean>
  set_zoom?: (percent: number) => Promise<boolean>

  save_transfer?: (token: string, filename: string) => Promise<DesktopSaveResult>
  cancel_task?: (taskId: string) => Promise<boolean>
  download_file?: (filename: string, contentBase64: string) => Promise<DesktopSaveResult>
  save_file?: (filename: string, contentBase64: string) => Promise<DesktopSaveResult>
  open_file?: (accept?: string) => Promise<DesktopOpenResult>
  register_archive?: (file: File, purpose: 'fmc' | 'checkpoint' | 'tsf') => Promise<string>
  open_fmc_backup?: () => Promise<DesktopOpenResult>
  install_update?: (attemptId: string) => Promise<DesktopUpdateResult>
  update_check?: () => Promise<DesktopUpdateCheckResult>
  update_download?: () => Promise<DesktopUpdateResult>
  update_cancel?: () => Promise<boolean>
  app_rendered?: () => Promise<boolean>
  backend_api_ready?: () => Promise<boolean>
  startup_mark?: (name: string) => Promise<boolean>
}

declare global {
  interface Window {
    pywebview?: {
      api?: PyWebViewApi
    }
  }
}
