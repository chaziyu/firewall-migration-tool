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

  save_transfer?: (token: string, filename: string) => Promise<DesktopSaveResult>
  cancel_task?: (taskId: string) => Promise<boolean>
  download_file?: (filename: string, contentBase64: string) => Promise<DesktopSaveResult>
  save_file?: (filename: string, contentBase64: string) => Promise<DesktopSaveResult>
  open_file?: (accept?: string) => Promise<DesktopOpenResult>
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

export function isDesktopApp(): boolean {
  return typeof window !== 'undefined' && Boolean(window.pywebview)
}

export function getDesktopApi(): PyWebViewApi | undefined {
  return typeof window !== 'undefined' ? window.pywebview?.api : undefined
}

export function notifyDesktopBackendReady(): void {
  const api = getDesktopApi()
  if (!api?.backend_api_ready) return
  void api.backend_api_ready().catch(() => undefined)
}

export function subscribeToNativeTasks(listener: (task: NativeTaskEvent) => void): () => void {
  const onEvent = (event: Event) => {
    const detail = (event as CustomEvent<{ name?: string; payload?: NativeTaskEvent }>).detail
    if (detail?.name === 'native_task' && detail.payload) listener(detail.payload)
  }
  window.addEventListener('fw-native-event', onEvent)
  return () => window.removeEventListener('fw-native-event', onEvent)
}

export async function cancelNativeTask(taskId: string): Promise<boolean> {
  const api = getDesktopApi()
  if (!api?.cancel_task || !taskId) return false
  return Boolean(await api.cancel_task(taskId))
}

async function blobToBase64(blob: Blob): Promise<string> {
  const bytes = new Uint8Array(await blob.arrayBuffer())
  const chunks: string[] = []
  const chunkSize = 0x8000
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    chunks.push(String.fromCharCode(...bytes.subarray(offset, offset + chunkSize)))
  }
  return btoa(chunks.join(''))
}

function stageDesktopTransfer(blob: Blob): Promise<DesktopTransferResult> {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest()
    request.open('POST', '/_desktop_transfer/register')
    request.responseType = 'json'
    request.setRequestHeader('Content-Type', 'application/octet-stream')
    request.onload = () => {
      const result = request.response as Partial<DesktopTransferResult> | null
      if (request.status < 200 || request.status >= 300 || !result || typeof result.token !== 'string') {
        reject(new Error(result?.error || 'Could not stage desktop export'))
        return
      }
      resolve({ token: result.token, size: Number(result.size) })
    }
    request.onerror = () => reject(new Error('Could not stage desktop export'))
    request.onabort = () => reject(new DOMException('Desktop export cancelled', 'AbortError'))
    request.send(blob)
  })
}

export async function saveBlobWithFallback(
  blob: Blob,
  filename: string,
): Promise<{ status: 'saved' | 'cancelled' | 'downloaded'; filename: string; path?: string }> {
  const api = getDesktopApi()
  if (api?.save_transfer) {
    const transfer = await stageDesktopTransfer(blob)
    const result = await api.save_transfer(transfer.token, filename)
    if (result?.cancelled) return { status: 'cancelled', filename }
    if (!result?.saved) throw new Error(result?.error || 'Could not save file')
    return {
      status: 'saved',
      filename: result.filename || filename,
      ...(result.path ? { path: result.path } : {}),
    }
  }
  if (api?.save_file || api?.download_file) {
    const contentBase64 = await blobToBase64(blob)
    const result = api.save_file
      ? await api.save_file(filename, contentBase64)
      : await api.download_file!(filename, contentBase64)
    if (result?.cancelled) return { status: 'cancelled', filename }
    if (!result?.saved) throw new Error(result?.error || 'Could not save file')
    return {
      status: 'saved',
      filename: result.filename || filename,
      ...(result.path ? { path: result.path } : {}),
    }
  }

  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.append(link)
  try {
    link.click()
  } finally {
    link.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return { status: 'downloaded', filename }
}

function base64ToBytes(contentBase64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(contentBase64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

export async function openFileWithDesktopApi(accept?: string): Promise<File | null> {
  const api = getDesktopApi()
  if (!api?.open_file) {
    throw new Error('Desktop file picker is not available')
  }
  const result = await api.open_file(accept ?? '')
  if (result?.cancelled) return null
  if (result?.selected && result.filename && typeof result.download_url === 'string' && result.download_url) {
    const response = await fetch(result.download_url, { credentials: 'same-origin' })
    if (!response.ok) {
      throw new Error('Could not read selected file')
    }
    const blob = await response.blob()
    return new File([blob], result.filename)
  }
  if (!result?.selected || !result.filename || typeof result.content_base64 !== 'string') {
    throw new Error(result?.error || 'Could not open file')
  }
  return new File([base64ToBytes(result.content_base64)], result.filename)
}

let desktopGuardsCleanup: (() => void) | null = null

function isTextEditableTarget(target: EventTarget | null): target is HTMLInputElement | HTMLTextAreaElement {
  if (typeof HTMLInputElement !== 'undefined' && target instanceof HTMLInputElement) {
    const nonTextTypes = new Set(['button', 'checkbox', 'color', 'file', 'hidden', 'image', 'radio', 'range', 'reset', 'submit'])
    return !nonTextTypes.has((target.type || 'text').toLowerCase())
  }
  return typeof HTMLTextAreaElement !== 'undefined' && target instanceof HTMLTextAreaElement
}

function findSelectableContainer(target: EventTarget | null): Element | null {
  if (typeof Element === 'undefined' || !(target instanceof Element)) return null
  return target.closest('code, pre, td, .fw-mono, .ui-kv-grid dd, [role="alert"]')
}

function isBlockedDesktopShortcut(event: KeyboardEvent): boolean {
  const key = event.key.toLowerCase()
  const ctrl = event.ctrlKey || event.metaKey
  if (event.key === 'F5' || event.key === 'F12') return true
  if (event.altKey && (event.key === 'ArrowLeft' || event.key === 'ArrowRight')) return true
  if (!ctrl) return false
  if (key === 'r' || key === 'p' || key === 'u' || key === 's') return true
  if (event.shiftKey && (key === 'i' || key === 'j' || key === 'c')) return true
  return false
}

function installDesktopGuards(): () => void {
  if (typeof window === 'undefined' || typeof document === 'undefined') return () => { }
  document.documentElement.dataset.desktop = 'true'

  let menuEl: HTMLDivElement | null = null
  const closeMenu = () => {
    if (menuEl) {
      menuEl.remove()
      menuEl = null
    }
  }

  const onDragOver = (event: DragEvent) => {
    event.preventDefault()
    const inDropzone = event.target instanceof Element && Boolean(event.target.closest('.dropzone'))
    if (!inDropzone && event.dataTransfer) {
      event.dataTransfer.dropEffect = 'none'
    }
  }

  const onDrop = (event: DragEvent) => {
    event.preventDefault()
  }

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === 'Escape') closeMenu()
    if (isBlockedDesktopShortcut(event)) {
      event.preventDefault()
    }
  }

  const addMenuItem = (
    parent: HTMLElement,
    label: string,
    disabled: boolean,
    onAction: () => void | Promise<void>,
  ) => {
    const item = document.createElement('button')
    item.type = 'button'
    item.textContent = label
    item.disabled = disabled
    item.style.cssText = [
      'display:block',
      'width:100%',
      'text-align:left',
      'padding:6px 12px',
      'border:0',
      'border-radius:var(--radius-sm)',
      'background:transparent',
      'color:var(--text-main)',
      'font:inherit',
      'cursor:' + (disabled ? 'not-allowed' : 'pointer'),
      'opacity:' + (disabled ? '0.45' : '1'),
    ].join(';')
    if (!disabled) {
      item.addEventListener('mouseenter', () => {
        item.style.background = 'var(--surface-hover)'
      })
      item.addEventListener('mouseleave', () => {
        item.style.background = 'transparent'
      })
      item.addEventListener('click', (clickEvent) => {
        clickEvent.stopPropagation()
        closeMenu()
        void onAction()
      })
    }
    parent.append(item)
  }

  const onContextMenu = (event: MouseEvent) => {
    event.preventDefault()
    closeMenu()

    const editable = isTextEditableTarget(event.target) ? event.target : null
    const selectionText = window.getSelection()?.toString() ?? ''
    const selectableContainer = editable ? null : findSelectableContainer(event.target)

    const items: Array<{ label: string; disabled: boolean; action: () => void | Promise<void> }> = []
    if (editable) {
      const start = editable.selectionStart ?? 0
      const end = editable.selectionEnd ?? 0
      const hasRange = end > start
      const selected = hasRange ? editable.value.slice(start, end) : ''
      const isWritable = !editable.disabled && !editable.readOnly
      const isPassword = (editable.type || '').toLowerCase() === 'password'

      if (isWritable) {
        items.push({
          label: 'Cut',
          disabled: !hasRange || isPassword,
          action: async () => {
            if (!selected || isPassword) return
            await navigator.clipboard?.writeText(selected)
            editable.setRangeText('', start, end, 'start')
            editable.dispatchEvent(new Event('input', { bubbles: true }))
          },
        })
      }
      items.push({
        label: 'Copy',
        disabled: !hasRange || isPassword,
        action: async () => {
          if (selected && !isPassword) await navigator.clipboard?.writeText(selected)
        },
      })
      if (isWritable && navigator.clipboard?.readText) {
        items.push({
          label: 'Paste',
          disabled: false,
          action: async () => {
            const text = await navigator.clipboard.readText()
            if (typeof text !== 'string') return
            const curStart = editable.selectionStart ?? editable.value.length
            const curEnd = editable.selectionEnd ?? curStart
            editable.setRangeText(text, curStart, curEnd, 'end')
            editable.dispatchEvent(new Event('input', { bubbles: true }))
          },
        })
      }
      items.push({
        label: 'Select All',
        disabled: editable.value.length === 0,
        action: () => {
          editable.focus()
          editable.select()
        },
      })
    } else if (selectionText || selectableContainer) {
      const textToCopy = selectionText || selectableContainer?.textContent?.trim() || ''
      if (textToCopy) {
        items.push({
          label: 'Copy',
          disabled: false,
          action: async () => {
            await navigator.clipboard?.writeText(textToCopy)
          },
        })
      }
      if (selectableContainer) {
        items.push({
          label: 'Select All',
          disabled: false,
          action: () => {
            const range = document.createRange()
            range.selectNodeContents(selectableContainer)
            const sel = window.getSelection()
            sel?.removeAllRanges()
            sel?.addRange(range)
          },
        })
      }
    }

    if (items.length === 0) return

    const menu = document.createElement('div')
    menu.setAttribute('role', 'menu')
    menu.style.cssText = [
      'position:fixed',
      'z-index:9999',
      'min-width:140px',
      'padding:4px',
      'border:1px solid var(--line)',
      'border-radius:var(--radius-md)',
      'background:var(--surface)',
      'box-shadow:var(--shadow-popover)',
      'font-family:var(--font-ui)',
      'font-size:var(--font-size-small)',
    ].join(';')
    for (const entry of items) {
      addMenuItem(menu, entry.label, entry.disabled, entry.action)
    }
    document.body.append(menu)
    const rect = menu.getBoundingClientRect()
    const left = Math.min(event.clientX, Math.max(8, window.innerWidth - rect.width - 8))
    const top = Math.min(event.clientY, Math.max(8, window.innerHeight - rect.height - 8))
    menu.style.left = `${left}px`
    menu.style.top = `${top}px`
    menuEl = menu
  }

  window.addEventListener('dragover', onDragOver)
  window.addEventListener('drop', onDrop)
  window.addEventListener('keydown', onKeyDown)
  window.addEventListener('contextmenu', onContextMenu)
  window.addEventListener('pointerdown', closeMenu)
  window.addEventListener('blur', closeMenu)
  window.addEventListener('resize', closeMenu)

  return () => {
    closeMenu()
    delete document.documentElement.dataset.desktop
    window.removeEventListener('dragover', onDragOver)
    window.removeEventListener('drop', onDrop)
    window.removeEventListener('keydown', onKeyDown)
    window.removeEventListener('contextmenu', onContextMenu)
    window.removeEventListener('pointerdown', closeMenu)
    window.removeEventListener('blur', closeMenu)
    window.removeEventListener('resize', closeMenu)
  }
}

export function initDesktopRuntime(): () => void {
  if (typeof window === 'undefined') return () => { }
  if (desktopGuardsCleanup) return desktopGuardsCleanup

  const activate = () => {
    if (!desktopGuardsCleanup && isDesktopApp()) {
      desktopGuardsCleanup = installDesktopGuards()
    }
  }

  activate()
  const onReady = () => activate()
  window.addEventListener('pywebviewready', onReady)

  return () => {
    window.removeEventListener('pywebviewready', onReady)
    if (desktopGuardsCleanup) {
      desktopGuardsCleanup()
      desktopGuardsCleanup = null
    }
  }
}
