import { useEffect, useRef, useState } from 'react'
import type { SourcePreviewData } from '../source/types'
import { renderMarkdownBlocks } from './markdown'
import { chatFetch, chatStatePath, workspaceChatStatePath } from './chatApi'
import { CHAT_LABELS, CHAT_QUESTIONS } from './chatModes'
import type { ChatMode, ToolChatSnapshot } from './workspaceChatContext'

export interface ChatMessage {
  role: 'user' | 'assistant'
  content: string
  error?: boolean
}

export interface KeyStatus {
  configured: boolean
  source: string | null
  masked: string | null
  remembered?: boolean
}

type CapabilityChecks = { connection?: boolean; thinking_requested?: boolean; reasoning_observed?: boolean; sampling_sent?: boolean; tools_verified?: boolean; structured_verified?: boolean }

type Settings = {
  ctc_available?: boolean
  ctc_import_allowed?: boolean
  ctc_imported?: boolean
  ctc_insecure_http?: boolean
  ctc_reasoning_effort?: string | null
  ctc_inference_profile?: string | null
  ctc_agent_enabled?: boolean
  ctc_capabilities?: CapabilityChecks
  capabilities?: CapabilityChecks
  ctc_generation_tokens?: number | null
  ctc_detailed_generation_tokens?: number | null
  can_remember?: boolean
  key_status?: KeyStatus
  ok?: boolean
  error?: string
  message?: string
}

export function ConfigChatWidget({
  vendor,
  filename,
  preview,
  mode = preview ? 'report' : 'general',
  snapshot,
  open,
  onOpenChange,
  onStatusChange,
  hideFloatingTrigger = false,
}: {
  vendor: string
  filename: string
  preview?: SourcePreviewData
  mode?: ChatMode
  snapshot?: ToolChatSnapshot
  open?: boolean
  onOpenChange?: (open: boolean) => void
  onStatusChange?: (status: 'idle' | 'processing' | 'unread') => void
  hideFloatingTrigger?: boolean
}) {
  const [internalOpen, setInternalOpen] = useState(false)
  const isOpen = open ?? internalOpen
  const setIsOpen = (next: boolean | ((prev: boolean) => boolean)) => {
    const resolved = typeof next === 'function' ? next(isOpen) : next
    if (onOpenChange) onOpenChange(resolved)
    else setInternalOpen(resolved)
  }
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [question, setQuestion] = useState('')
  const [sending, setSending] = useState(false)
  const [waitingForSession, setWaitingForSession] = useState(false)
  const [unread, setUnread] = useState(false)
  const openRef = useRef(isOpen)
  const mounted = useRef(true)
  const requestInFlight = useRef(false)
  const loadedState = useRef<{ path: string; attempt: number } | null>(null)
  const [elapsed, setElapsed] = useState(0)
  const [timing, setTiming] = useState<{
    context_ms: number; inference_ms: number; total_ms: number; context_chars: number; context_cache_hit: boolean
    request_chars?: number; generation_budget?: number; reasoning_requested?: string; reasoning_sent?: string
    context_route?: string; context_budget_chars?: number | null
    reasoning_fallback?: boolean; finish_reason?: string; prompt_tokens?: number; completion_tokens?: number
    reasoning_tokens?: number; total_tokens?: number; truncated?: boolean
    inference_profile?: string; temperature_sent?: number; top_p_sent?: number | null; top_k_sent?: number | null
    reasoning_observed?: boolean; inference_rounds?: number; tool_calls?: number; consistency_warnings?: number
  } | null>(null)
  const [vendorMismatch, setVendorMismatch] = useState<string | null>(null)
  const [keyStatus, setKeyStatus] = useState<KeyStatus>({ configured: false, source: null, masked: null })
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [keyInput, setKeyInput] = useState('')
  const [ctcAvailable, setCtcAvailable] = useState(false)
  const [ctcImportAllowed, setCtcImportAllowed] = useState(false)
  const [ctcImported, setCtcImported] = useState(false)
  const [ctcInsecureHttp, setCtcInsecureHttp] = useState(false)
  const [reasoningEffort, setReasoningEffort] = useState<string | null>(null)
  const [inferenceProfile, setInferenceProfile] = useState<string | null>(null)
  const [capabilities, setCapabilities] = useState<CapabilityChecks>({})
  const [agentEnabled, setAgentEnabled] = useState(false)
  const [generationBudget, setGenerationBudget] = useState<string | null>(null)
  const [canRemember, setCanRemember] = useState(false)
  const [remember, setRemember] = useState(false)
  const [settingsBusy, setSettingsBusy] = useState(false)
  const [settingsReady, setSettingsReady] = useState(false)
  const [settingsLoadAttempt, setSettingsLoadAttempt] = useState(0)
  const [settingsMessage, setSettingsMessage] = useState('')
  const settingsInFlight = useRef(false)
  const sourcePreview = mode === 'report' ? preview : undefined
  const revision = snapshot?.mode === mode ? snapshot.revision : 'empty'
  const sourceIdentity = mode + ':' + (sourcePreview ? (sourcePreview.source_digest ?? sourcePreview.source_evidence?.source_text ?? '') + ':' + (sourcePreview.evidence_id ?? '') : revision)
  const activeSource = useRef({ vendor, filename, sourceIdentity })
  const chatVendor = sourcePreview?.vendor || vendor || 'firewall'
  const chatFilename = filename || sourcePreview?.source_evidence?.source_name || 'config'
  const statePath = sourcePreview ? chatStatePath(chatVendor, chatFilename, sourcePreview.source_digest, sourcePreview.evidence_id) : workspaceChatStatePath(mode, revision)
  const providerLabel = 'CTC Internal AI'

  function applySettings(data: Settings) {
    if (data.ctc_available !== undefined) setCtcAvailable(data.ctc_available)
    if (data.ctc_import_allowed !== undefined) setCtcImportAllowed(data.ctc_import_allowed)
    if (data.ctc_imported !== undefined) setCtcImported(data.ctc_imported)
    if (data.ctc_insecure_http !== undefined) setCtcInsecureHttp(data.ctc_insecure_http)
    if (data.ctc_reasoning_effort !== undefined) setReasoningEffort(data.ctc_reasoning_effort)
    if (data.ctc_inference_profile !== undefined) setInferenceProfile(data.ctc_inference_profile)
    if (data.ctc_capabilities !== undefined) setCapabilities(data.ctc_capabilities)
    if (data.ctc_agent_enabled !== undefined) setAgentEnabled(data.ctc_agent_enabled)
    if (data.ctc_generation_tokens !== undefined) setGenerationBudget(data.ctc_generation_tokens == null ? null : `${data.ctc_generation_tokens.toLocaleString()} / ${data.ctc_detailed_generation_tokens?.toLocaleString() ?? "—"}`)
    if (data.can_remember !== undefined) setCanRemember(data.can_remember)
    if (data.key_status) {
      setKeyStatus(data.key_status)
      setRemember(data.key_status.remembered || (!data.key_status.configured && data.can_remember === true))
    }
  }
  const messagesEndRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLTextAreaElement>(null)
  const dialogRef = useRef<HTMLDialogElement>(null)
  const readyToChat = settingsReady && keyStatus.configured && ctcAvailable
  const busy = sending || settingsBusy || waitingForSession
  const showManualKey = ctcAvailable && !ctcImportAllowed

  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])

  useEffect(() => {
    openRef.current = isOpen
    // Opening is also controlled externally; acknowledge the unread flag on that transition.
    // oxlint-disable-next-line react/set-state-in-effect
    if (isOpen) setUnread(false)
  }, [isOpen])

  useEffect(() => {
    onStatusChange?.(sending || waitingForSession ? 'processing' : unread && !isOpen ? 'unread' : 'idle')
  }, [onStatusChange, sending, waitingForSession, unread, isOpen])

  useEffect(() => () => onStatusChange?.('idle'), [onStatusChange])

  useEffect(() => {
    // Opening an already initialized controller must not fetch or replace its
    // history while a request is in flight. Explicit Retry/Refresh still works.
    if (!isOpen || requestInFlight.current ||
        (loadedState.current?.path === statePath && loadedState.current.attempt === settingsLoadAttempt)) return
    let active = true
    let retry: ReturnType<typeof setTimeout> | undefined
    setSettingsReady(false)
    setSettingsOpen(false)
    setSettingsMessage('')
    async function load() {
      try {
        const res = await chatFetch(statePath)
        if (!active) return
        if (res.status === 409) {
          // A previous context or browser request may still own the session lock.
          // Poll only the read-only state endpoint; never replay a prompt.
          setWaitingForSession(true)
          retry = setTimeout(() => void load(), 2000)
          return
        }
        if (!res.ok) {
          const error = await res.json().catch(() => ({})) as Settings
          throw new Error(error.error || 'Could not load AI settings.')
        }
        const data = await res.json() as { history?: ChatMessage[]; vendor_mismatch?: string | null } & Settings
        if (!active) return
        applySettings(data)
        setMessages(Array.isArray(data.history) ? data.history : [])
        setVendorMismatch(data.vendor_mismatch ?? null)
        loadedState.current = { path: statePath, attempt: settingsLoadAttempt }
        setWaitingForSession(false)
        setSettingsReady(true)
      } catch (error: unknown) {
        if (active) {
          setWaitingForSession(false)
          setSettingsMessage(error instanceof Error ? error.message : 'Could not load AI settings. Retry.')
        }
      }
    }
    void load()
    return () => {
      active = false
      if (retry !== undefined) clearTimeout(retry)
      setWaitingForSession(false)
    }
  }, [isOpen, settingsLoadAttempt, statePath])

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ block: 'end' })
  }, [messages, sending, isOpen])

  useEffect(() => {
    if (!isOpen) return
    const dialog = dialogRef.current
    if (!dialog) return
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null
    if (!dialog.open) dialog.showModal()
    return () => {
      if (dialog.open) dialog.close()
      if (trigger?.isConnected) trigger.focus()
    }
  }, [isOpen])

  useEffect(() => {
    if (isOpen && readyToChat && !settingsOpen) inputRef.current?.focus()
  }, [isOpen, readyToChat, settingsOpen])

  useEffect(() => {
    activeSource.current = { vendor, filename, sourceIdentity }
    // Source changes must invalidate chat state without remounting the request controller.
    // oxlint-disable-next-line react/set-state-in-effect
    setMessages([])
    setQuestion('')
    setTiming(null)
    setVendorMismatch(null)
  }, [vendor, filename, sourceIdentity])

  useEffect(() => {
    if (!sending) return
    const start = performance.now()
    const timer = setInterval(() => setElapsed(Math.floor((performance.now() - start) / 1000)), 1000)
    return () => clearInterval(timer)
  }, [sending])

  useEffect(() => {
    const input = inputRef.current
    if (!input) return
    input.style.height = 'auto'
    input.style.height = Math.min(input.scrollHeight + 2, 96) + 'px'
  }, [question, isOpen, readyToChat])

  async function saveApiKey(value: string | undefined) {
    if (!settingsReady || settingsInFlight.current || sending) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    setSettingsMessage('')
    try {
      const res = await chatFetch('/api/chat/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: value, remember: value ? remember : false }),
      })
      const data = (await res.json()) as Settings
      if (!res.ok || data.ok === false) {
        setSettingsMessage(data.error || 'Could not save AI settings.')
        return
      }
      applySettings(data)
      setKeyInput('')
      setMessages([])
      setTiming(null)
      setVendorMismatch(null)
      setSettingsMessage(value === '' ? 'Saved credential removed.' : 'Settings saved.')
      setSettingsOpen(false)
    } catch {
      setSettingsMessage('Could not save AI settings.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  async function importProvider(file: File) {
    if (!ctcImportAllowed || settingsInFlight.current || sending || !settingsReady) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    setSettingsMessage('')
    try {
      if (!file.name.toLowerCase().endsWith('.json') || file.size < 1 || file.size > 16384) {
        setSettingsMessage('Select a JSON provisioning file up to 16 KB.')
        return
      }
      const payload: unknown = JSON.parse((await file.text()).replace(/^\uFEFF/, ''))
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        setSettingsMessage('Invalid provider JSON.')
        return
      }
      const profile = payload as { base_url?: unknown; model?: unknown }
      if (typeof profile.base_url !== 'string' || typeof profile.model !== 'string' ||
          profile.base_url.length > 2048 || profile.model.length > 256) {
        setSettingsMessage('Invalid endpoint or model in provider JSON.')
        return
      }
      const warning = profile.base_url.toLowerCase().startsWith('http://')
        ? '\nHTTP is unencrypted. Use approved synthetic test data only.' : ''
      if (!window.confirm('Import or replace CTC provider settings for this Windows account?' + '\nEndpoint: ' +
          profile.base_url + '\nModel: ' + profile.model + warning +
          '\nOnly import a file supplied by your department.')) return
      const res = await chatFetch('/api/chat/provisioning', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const data = (await res.json()) as Settings
      if (!res.ok || !data.ok) {
        setSettingsMessage(data.error || 'Provider import failed.')
        return
      }
      applySettings(data)
      setKeyInput('')
      setMessages([])
      setTiming(null)
      setVendorMismatch(null)
      setSettingsOpen(false)
      setSettingsMessage('Provider imported and saved on this device. Test connection before sending data.')
    } catch {
      // Never echo file contents or parsing exceptions: the document contains a token.
      setSettingsMessage('Provider import failed. Check the approved JSON file.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  async function removeProvider() {
    if (!ctcImported || settingsInFlight.current || sending || !settingsReady ||
        !window.confirm('Remove the imported CTC settings and saved token from this Windows account?')) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    try {
      const res = await chatFetch('/api/chat/provisioning', { method: 'DELETE' })
      const data = (await res.json()) as Settings
      if (!res.ok || !data.ok) {
        setSettingsMessage(data.error || 'Could not remove provider.')
        return
      }
      applySettings(data)
      setKeyInput('')
      setMessages([])
      setTiming(null)
      setVendorMismatch(null)
      setSettingsOpen(false)
      setSettingsMessage('Imported provider and credential removed.')
    } catch {
      setSettingsMessage('Could not remove provider.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  async function testConnection() {
    if (settingsInFlight.current || sending) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    setSettingsMessage('')
    try {
      const res = await chatFetch('/api/chat/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: keyInput.trim() || undefined, capabilities: inferenceProfile === 'gemma' && agentEnabled }),
      })
      const data = (await res.json()) as Settings
      if (data.capabilities) setCapabilities(data.capabilities)
      setSettingsMessage(res.ok && data.ok ? (data.capabilities ? 'Capability probe completed.' : 'Connection verified.') : data.error || 'Connection failed.')
    } catch {
      setSettingsMessage('Connection failed.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  async function clearConversation() {
    if (!settingsReady || settingsInFlight.current || sending) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    try {
      const res = await chatFetch('/api/chat', { method: 'DELETE' })
      if (!res.ok) throw new Error()
      setMessages([])
      setTiming(null)
      setQuestion('')
      setVendorMismatch(null)
      setSettingsMessage('')
    } catch {
      setSettingsMessage('Could not start a new chat. Retry.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  async function sendQuestion(rawQuestion: string) {
    const trimmed = rawQuestion.trim()
    if (!trimmed || requestInFlight.current || busy || settingsInFlight.current || !settingsReady) return
    if (!keyStatus.configured || !ctcAvailable) {
      setSettingsOpen(true)
      return
    }
    requestInFlight.current = true
    setQuestion('')
    setTiming(null)
    setElapsed(0)
    setSending(true)
    setMessages((prev) => [...prev, { role: 'user', content: trimmed }])

    try {
      const base = {
        question: trimmed,
        vendor: chatVendor,
        filename: chatFilename,
        ...(sourcePreview ? {} : { workspace_mode: mode, context_revision: revision, context: snapshot?.mode === mode ? snapshot.fields : {} }),
      }
      const post = (context: Record<string, unknown>) => chatFetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ...base, ...context }),
      })
      // Normal path uses the session-authorized source identity. Only restore
      // evidence once if that cache expires before inference begins.
      let res = await post(!sourcePreview ? {} : sourcePreview.source_digest ? {
        source_digest: sourcePreview.source_digest,
        evidence_id: sourcePreview.evidence_id ?? undefined,
        source_name: sourcePreview.source_evidence?.source_name ?? undefined,
      } : sourcePreview.source_evidence ? { source: sourcePreview.source_evidence } : { preview: sourcePreview })
      if (res.status === 410 && sourcePreview?.source_evidence) {
        const failure = await res.json() as { code?: string }
        if (!mounted.current || activeSource.current.sourceIdentity !== sourceIdentity) return
        if (failure.code === 'chat_source_expired') res = await post({ source: sourcePreview.source_evidence })
        else throw new Error('Source evidence expired. Reload the configuration.')
      }
      const data = (await res.json()) as {
        ok?: boolean
        reply?: string
        error?: string
        history?: ChatMessage[]
        vendor_mismatch?: string | null
        key_status?: KeyStatus
        timing?: NonNullable<typeof timing>
      }
      if (!mounted.current || activeSource.current.vendor !== vendor || activeSource.current.filename !== filename || activeSource.current.sourceIdentity !== sourceIdentity) return
      // Never silently switch to a different provider after an expired session.
      if (res.ok) applySettings(data)
      if (data.timing) setTiming(data.timing)
      if (res.status === 409) {
        loadedState.current = null
        setQuestion(current => current || trimmed)
        setSettingsMessage(data.error || 'AI session changed. Reload provider settings before retrying.')
        setSettingsReady(false)
        if (data.error?.startsWith('AI chat is busy')) setSettingsLoadAttempt(attempt => attempt + 1)
      }
      if (data.vendor_mismatch !== undefined) setVendorMismatch(data.vendor_mismatch ?? null)

      if (!res.ok) {
        setMessages((prev) => [...prev, { role: 'assistant', content: `⚠️ ${data.error || 'Chat request failed.'}`, error: true }])
      } else if (data.ok === false) {
        setMessages((prev) => [...prev, { role: 'assistant', content: data.reply || '⚠️ Chat request failed.', error: true }])
        if (!keyStatus.configured) setSettingsOpen(true)
      } else if (Array.isArray(data.history)) {
        setMessages(data.history)
      } else if (data.reply) {
        setMessages((prev) => [...prev, { role: 'assistant', content: data.reply! }])
      }
    } catch (err) {
      if (!mounted.current || activeSource.current.vendor !== vendor || activeSource.current.filename !== filename || activeSource.current.sourceIdentity !== sourceIdentity) return
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', content: `⚠️ Network error: ${err instanceof Error ? err.message : 'Request failed'}`, error: true },
      ])
    } finally {
      requestInFlight.current = false
      if (mounted.current && activeSource.current.sourceIdentity === sourceIdentity) {
        setSending(false)
        if (!openRef.current) setUnread(true)
        else inputRef.current?.focus()
      }
    }
  }

  const importControl = (replace: boolean) => (
    <label className="fw-chat-file-button">
      {replace ? 'Replace provider JSON' : 'Import provider JSON'}
      <input id="fw-chat-provider-file" type="file" accept=".json,application/json"
        aria-label={replace ? 'Replace provider JSON' : 'Import provider JSON'}
        disabled={busy || !settingsReady}
        onChange={(e) => {
          const file = e.currentTarget.files?.[0]
          e.currentTarget.value = ''
          if (file) void importProvider(file)
        }} />
    </label>
  )

  const manualKeyControl = (
    <>
      <label className="fw-chat-key-label" htmlFor="fw-chat-key-input">CTC API token</label>
      <div className="fw-chat-key-form">
        <input type="password" id="fw-chat-key-input" className="fw-chat-input"
          placeholder="Enter authorized API token"
          autoComplete="off" value={keyInput} disabled={busy}
          onChange={(e) => setKeyInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.nativeEvent.isComposing && e.nativeEvent.keyCode !== 229 && keyInput.trim()) {
              e.preventDefault()
              void saveApiKey(keyInput.trim())
            }
          }} />
        <button type="button" className="fw-chat-btn-primary" disabled={busy || !keyInput.trim()}
          onClick={() => void saveApiKey(keyInput.trim())}>Save</button>
      </div>
      {canRemember && <label className="fw-chat-key-hint">
        <input type="checkbox" checked={remember} disabled={busy} onChange={(e) => setRemember(e.target.checked)} /> Remember on this device
      </label>}
      {keyStatus.configured && <button type="button" className="fw-chat-btn-secondary" disabled={busy}
        onClick={() => void saveApiKey('')}>Clear credential</button>}
    </>
  )

  return (
    <>
      {!hideFloatingTrigger && (
        <button type="button" id="fw-chat-fab" className="fw-chat-fab" aria-expanded={isOpen}
          aria-label="Ask AI about this workspace" title="Ask AI about this workspace"
          onClick={() => setIsOpen((current) => !current)}>
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
          </svg>
        </button>
      )}
      {isOpen && (
        <dialog ref={dialogRef} id="fw-chat-panel" className="fw-chat-panel" aria-labelledby="fw-chat-title"
          onCancel={(e) => { e.preventDefault(); setIsOpen(false) }}>
          <header className="fw-chat-header">
            <div className="fw-chat-heading">
              <h2 id="fw-chat-title" className="fw-chat-header-title">CTC AI</h2>
              <div className="fw-chat-header-sub" title={filename}>{CHAT_LABELS[mode]}{sourcePreview ? ` · ${chatFilename}` : snapshot?.mode === mode ? ' · Summary only' : ' · No result context'}</div>
            </div>
            <div className="fw-chat-controls">
              <button type="button" id="fw-chat-clear" className="fw-chat-icon-btn" aria-label="New chat" title="New chat"
                disabled={busy || !readyToChat} onClick={() => void clearConversation()}>
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>
              </button>
              <button type="button" id="fw-chat-key-toggle" className="fw-chat-icon-btn" aria-label="Provider settings" title="Provider settings"
                disabled={busy || !readyToChat} aria-expanded={settingsOpen && readyToChat} aria-controls="fw-chat-key-drawer"
                onClick={() => { setSettingsMessage(''); setSettingsOpen((current) => !current) }}>
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/><circle cx="8" cy="6" r="2" fill="var(--surface)"/><circle cx="15" cy="12" r="2" fill="var(--surface)"/><circle cx="10" cy="18" r="2" fill="var(--surface)"/></svg>
              </button>
              <button type="button" id="fw-chat-close" className="fw-chat-icon-btn" aria-label="Close chat assistant"
                title="Close (Esc)" onClick={() => setIsOpen(false)}>✕</button>
            </div>
          </header>
          {settingsOpen && readyToChat && (
            <div id="fw-chat-key-drawer" className="fw-chat-key-drawer">
              <div className="fw-chat-key-row"><strong>{providerLabel}</strong><span className="fw-chat-key-hint">{keyStatus.remembered ? 'Saved on this device' : 'Current session only'}</span></div>
              {reasoningEffort && <div className="fw-chat-key-hint">{inferenceProfile === 'gemma' ? 'Gemma native thinking: ' + (reasoningEffort === 'off' ? 'disabled' : 'requested') : 'Reasoning request: ' + (reasoningEffort === 'off' ? 'omitted' : reasoningEffort + ' (provider support not verified)')}</div>}
              {inferenceProfile === 'gemma' && <div className="fw-chat-key-hint">{!agentEnabled ? 'Single-inference mode · Agent tools disabled' : capabilities.connection ? 'Probe — reasoning observed: ' + (capabilities.reasoning_observed ? 'yes' : 'not reported') + ' · Tools: ' + (capabilities.tools_verified ? 'verified' : 'not verified') + ' · JSON: ' + (capabilities.structured_verified ? 'verified' : 'not verified') : 'Test connection to verify optional investigation tools.'}</div>}
              {generationBudget && <div className="fw-chat-key-hint">Generation budget: {generationBudget} tokens</div>}
              {ctcImportAllowed ? (
                <div className="fw-chat-settings-actions">
                  {importControl(true)}
                  <button type="button" className="fw-chat-btn-secondary" disabled={busy} onClick={() => void testConnection()}>Test connection</button>
                  {ctcImported && <button type="button" className="fw-chat-btn-secondary fw-chat-danger" disabled={busy}
                    onClick={() => void removeProvider()}>Remove provider</button>}
                  {!ctcImported && <button type="button" className="fw-chat-btn-secondary" disabled={busy}
                    onClick={() => void saveApiKey('')}>Clear credential</button>}
                </div>
              ) : <>
                {showManualKey && manualKeyControl}
                <button type="button" className="fw-chat-btn-secondary" disabled={busy} onClick={() => void testConnection()}>Test connection</button>
              </>}
            </div>
          )}
          {settingsMessage && <div className="fw-chat-settings-message" role="status">{settingsMessage}</div>}
          {vendorMismatch && <div className="fw-chat-mismatch">{vendorMismatch}</div>}
          <div className="fw-chat-privacy-notice" role={ctcInsecureHttp ? 'alert' : 'note'}>
            {ctcInsecureHttp
              ? 'HTTP test mode · Token and config summary unencrypted. Use approved non-sensitive test data.'
              : <>Questions and {sourcePreview ? 'redacted configuration summaries' : 'limited workspace metadata'} sent to {providerLabel} · Do not paste secrets.</>}
          </div>
          <div className="fw-chat-messages" aria-label="Conversation">
            {!settingsReady ? (
              <div className="fw-chat-setup">
                <h3>{waitingForSession ? 'Waiting for the previous AI request…' : settingsMessage ? 'Could not load AI settings' : 'Loading AI settings…'}</h3>
                {waitingForSession && <p role="status">Chat will reconnect automatically when the session is available.</p>}
                {settingsMessage && <button type="button" className="fw-chat-btn-secondary"
                  onClick={() => { setSettingsMessage(''); setSettingsLoadAttempt((attempt) => attempt + 1) }}>Retry</button>}
              </div>
            ) : !readyToChat ? (
              <div className="fw-chat-setup">
                <h3>Configure {providerLabel}</h3>
                {ctcImportAllowed ? <>
                  <p>Import the JSON supplied by your department. The profile and token are protected on this device.</p>
                  {importControl(false)}
                  <span className="fw-chat-key-hint">JSON only · Maximum 16 KB · Windows DPAPI</span>
                </> : showManualKey ? <>
                  <p>Enter your authorized API credential to start chatting.</p>
                  {manualKeyControl}
                </> : <p>CTC setup is unavailable in this deployment. Launch the authorized Windows application.</p>}
              </div>
            ) : messages.length === 0 && !sending ? (
              <div className="fw-chat-empty">
                <h3>How can I help?</h3>
                <p>{sourcePreview ? 'Analyze the loaded configuration using extracted evidence.' : 'Ask for engineering guidance. Results are limited to available workspace metadata.'}</p>
                <div className="fw-chat-suggestions">
                  {CHAT_QUESTIONS[mode].map((suggestion) => (
                    <button key={suggestion} type="button" className="fw-chat-suggestion-chip" disabled={busy}
                      onClick={() => void sendQuestion(suggestion)}>{suggestion}</button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((msg, idx) => (
                <div key={idx} className={`fw-chat-msg fw-chat-msg-${msg.role}${msg.error ? ' fw-chat-msg-error' : ''}`}>
                  {msg.role === 'user' ? msg.content : renderMarkdownBlocks(msg.content)}
                </div>
              ))
            )}
            {sending && <div className="fw-chat-progress" role="status">Processing request… {elapsed}s</div>}
             {timing && !sending && <div className="fw-chat-timing" title={[
               `Context: ${timing.context_ms} ms · Inference: ${timing.inference_ms} ms`,
               timing.context_route ? `Context route: ${timing.context_route}` : '',
               `Config: ${timing.context_chars.toLocaleString()} chars${timing.context_budget_chars == null ? '' : ` / ${timing.context_budget_chars.toLocaleString()} budget`} · Cache: ${timing.context_route === 'general' ? 'skipped' : timing.context_cache_hit ? 'hit' : 'miss'}`,
               timing.request_chars != null ? `Request: ${timing.request_chars.toLocaleString()} chars` : '',
               timing.generation_budget != null ? `Budget: ${timing.generation_budget.toLocaleString()} tokens` : '',
               timing.reasoning_sent != null ? `Reasoning requested: ${timing.reasoning_requested ?? 'unknown'} · Sent: ${timing.reasoning_sent}${timing.reasoning_fallback ? ' (fallback)' : ''}` : '',
               timing.inference_profile ? `Profile: ${timing.inference_profile} · Temperature: ${timing.temperature_sent ?? 'default'} · Top P: ${timing.top_p_sent ?? 'default'} · Top K: ${timing.top_k_sent ?? 'default'}` : '',
               timing.reasoning_observed != null ? `Reasoning output observed: ${timing.reasoning_observed ? 'yes' : 'not reported'}` : '',
               timing.inference_rounds != null ? `Inference rounds: ${timing.inference_rounds} · Tool calls: ${timing.tool_calls ?? 0} · Consistency warnings: ${timing.consistency_warnings ?? 0}` : '',
               timing.prompt_tokens != null ? `Input tokens: ${timing.prompt_tokens.toLocaleString()}` : '',
               timing.completion_tokens != null ? `Completion tokens: ${timing.completion_tokens.toLocaleString()}` : '',
               timing.reasoning_tokens != null ? `Reasoning tokens: ${timing.reasoning_tokens.toLocaleString()}` : '',
               timing.finish_reason ? `Finish: ${timing.finish_reason}` : '',
             ].filter(Boolean).join('\n')}>{timing.truncated || timing.finish_reason === 'length' ? 'Generation limit reached in' : 'Finished in'} {(timing.total_ms / 1000).toFixed(1)}s</div>}
            <div ref={messagesEndRef} />
          </div>
          {readyToChat && <form className="fw-chat-input-bar" onSubmit={(e) => { e.preventDefault(); void sendQuestion(question) }}>
            <textarea ref={inputRef} className="fw-chat-input" placeholder="Ask about this workspace..." aria-label="Question"
              rows={1} title="Enter to send · Shift+Enter for new line" autoComplete="off" disabled={settingsBusy} value={question}
              onChange={(e) => setQuestion(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing && e.nativeEvent.keyCode !== 229) {
                  e.preventDefault()
                  void sendQuestion(question)
                }
              }} />
            <button type="submit" className="fw-chat-btn-primary fw-chat-send" aria-label="Send question" title="Send (Enter)" disabled={busy || !question.trim()}>
              <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M12 19V5m-6 6 6-6 6 6"/></svg>
            </button>
          </form>}
        </dialog>
      )}
    </>
  )
}
import './ConfigChatWidget.css'
