import { useCallback, useEffect, useRef, useState, type RefObject } from 'react'
import type { SourcePreviewData } from '../source/types'
import { chatFetch, chatStatePath, workspaceChatStatePath } from './chatApi'
import type { ChatMode, ToolChatSnapshot } from './workspaceChatContext'
import type { ChatSettingsPayload, KeyStatus } from './useChatSettings'

export interface ChatMessage {
  role: 'user' | 'assistant'
  content: string
  error?: boolean
}

export interface ChatTiming {
  context_ms: number
  inference_ms: number
  total_ms: number
  context_chars: number
  context_cache_hit: boolean
  request_chars?: number
  generation_budget?: number
  reasoning_requested?: string
  reasoning_sent?: string
  context_route?: string
  context_budget_chars?: number | null
  reasoning_fallback?: boolean
  finish_reason?: string
  prompt_tokens?: number
  completion_tokens?: number
  reasoning_tokens?: number
  total_tokens?: number
  truncated?: boolean
  inference_profile?: string
  temperature_sent?: number
  top_p_sent?: number | null
  top_k_sent?: number | null
  reasoning_observed?: boolean
  inference_rounds?: number
  tool_calls?: number
  consistency_warnings?: number
}

export function useChatSession({
  vendor,
  filename,
  preview,
  mode,
  snapshot,
  isOpen,
  onStatusChange,
  settingsReady,
  setSettingsReady,
  settingsLoadAttempt,
  setSettingsLoadAttempt,
  setSettingsMessage,
  setSettingsOpen,
  settingsInFlight,
  keyStatus,
  ctcAvailable,
  applySettings,
  runSettingsAction,
  inputRef,
}: {
  vendor: string
  filename: string
  preview?: SourcePreviewData
  mode: ChatMode
  snapshot?: ToolChatSnapshot
  isOpen: boolean
  onStatusChange?: (status: 'idle' | 'processing' | 'unread') => void
  settingsReady: boolean
  setSettingsReady: (ready: boolean) => void
  settingsLoadAttempt: number
  setSettingsLoadAttempt: (updater: (attempt: number) => number) => void
  setSettingsMessage: (message: string) => void
  setSettingsOpen: (open: boolean) => void
  settingsInFlight: RefObject<boolean>
  keyStatus: KeyStatus
  ctcAvailable: boolean
  applySettings: (data: ChatSettingsPayload) => void
  runSettingsAction: (
    action: () => Promise<void>,
    fallbackMessage: string,
    options?: { requireReady?: boolean; clearMessage?: boolean },
  ) => Promise<void>
  inputRef: RefObject<HTMLTextAreaElement | null>
}) {
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [question, setQuestion] = useState('')
  const [sending, setSending] = useState(false)
  const [waitingForSession, setWaitingForSession] = useState(false)
  const [unread, setUnread] = useState(false)
  const [elapsed, setElapsed] = useState(0)
  const [timing, setTiming] = useState<ChatTiming | null>(null)
  const [vendorMismatch, setVendorMismatch] = useState<string | null>(null)

  const openRef = useRef(isOpen)
  const mounted = useRef(true)
  const requestInFlight = useRef(false)
  const loadedState = useRef<{ path: string; attempt: number } | null>(null)

  const sourcePreview = mode === 'report' ? preview : undefined
  const revision = snapshot?.mode === mode ? snapshot.revision : 'empty'
  const sourceIdentity = mode + ':' + (sourcePreview ? (sourcePreview.source_digest ?? sourcePreview.source_evidence?.source_text ?? '') + ':' + (sourcePreview.evidence_id ?? '') : revision)
  const activeSource = useRef({ vendor, filename, sourceIdentity })
  const chatVendor = sourcePreview?.vendor || vendor || 'firewall'
  const chatFilename = filename || sourcePreview?.source_evidence?.source_name || 'config'
  const statePath = sourcePreview
    ? chatStatePath(chatVendor, chatFilename, sourcePreview.source_digest, sourcePreview.evidence_id)
    : workspaceChatStatePath(mode, revision)

  const resetConversation = useCallback((clearQuestion = false) => {
    setMessages([])
    setTiming(null)
    setVendorMismatch(null)
    if (clearQuestion) setQuestion('')
  }, [])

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
          // Poll only the read-only state endpoint; never replay a prompt.
          setWaitingForSession(true)
          retry = setTimeout(() => void load(), 2000)
          return
        }
        if (!res.ok) {
          const error = (await res.json().catch(() => ({}))) as ChatSettingsPayload
          throw new Error(error.error || 'Could not load AI settings.')
        }
        const data = (await res.json()) as { history?: ChatMessage[]; vendor_mismatch?: string | null } & ChatSettingsPayload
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
  }, [applySettings, isOpen, setSettingsMessage, setSettingsOpen, setSettingsReady, settingsLoadAttempt, statePath])

  useEffect(() => {
    activeSource.current = { vendor, filename, sourceIdentity }
    // Source changes must invalidate chat state without remounting the request controller.
    // oxlint-disable-next-line react/set-state-in-effect
    resetConversation(true)
  }, [vendor, filename, sourceIdentity, resetConversation])

  useEffect(() => {
    if (!sending) return
    const start = performance.now()
    const timer = setInterval(() => setElapsed(Math.floor((performance.now() - start) / 1000)), 1000)
    return () => clearInterval(timer)
  }, [sending])

  async function clearConversation() {
    await runSettingsAction(async () => {
      const res = await chatFetch('/api/chat', { method: 'DELETE' })
      if (!res.ok) throw new Error()
      resetConversation(true)
      setSettingsMessage('')
    }, 'Could not start a new chat. Retry.', { clearMessage: false })
  }

  async function sendQuestion(rawQuestion: string) {
    const trimmed = rawQuestion.trim()
    if (!trimmed || requestInFlight.current || sending || waitingForSession || settingsInFlight.current || !settingsReady) return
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
      let res = await post(!sourcePreview ? {} : sourcePreview.source_digest ? {
        source_digest: sourcePreview.source_digest,
        evidence_id: sourcePreview.evidence_id ?? undefined,
        source_name: sourcePreview.source_evidence?.source_name ?? undefined,
      } : sourcePreview.source_evidence ? { source: sourcePreview.source_evidence } : { preview: sourcePreview })
      if (res.status === 410 && sourcePreview?.source_evidence) {
        const failure = (await res.json()) as { code?: string }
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
        timing?: ChatTiming
      } & ChatSettingsPayload
      if (!mounted.current || activeSource.current.vendor !== vendor || activeSource.current.filename !== filename || activeSource.current.sourceIdentity !== sourceIdentity) return
      if (res.ok) applySettings(data)
      if (data.timing) setTiming(data.timing)
      if (res.status === 409) {
        loadedState.current = null
        setQuestion((current) => current || trimmed)
        setSettingsMessage(data.error || 'AI session changed. Reload provider settings before retrying.')
        setSettingsReady(false)
        if (data.error?.startsWith('AI chat is busy')) setSettingsLoadAttempt((attempt) => attempt + 1)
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

  return {
    messages,
    question,
    setQuestion,
    sending,
    waitingForSession,
    elapsed,
    timing,
    vendorMismatch,
    sourcePreview,
    chatFilename,
    resetConversation,
    clearConversation,
    sendQuestion,
  }
}
