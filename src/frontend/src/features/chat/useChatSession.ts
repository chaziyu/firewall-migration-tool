import { useCallback, useEffect, useRef, useState, type RefObject } from 'react'
import type { SourcePreviewData } from '../source/types'
import {
  chatStatePath,
  clearChatConversation,
  loadChatState,
  sendChatMessage,
  workspaceChatStatePath,
  type ChatStatusPayload,
} from './chatApi'
import type { ChatMode, ToolChatSnapshot } from './workspaceChatContext'

export interface ChatMessage {
  role: 'user' | 'assistant'
  content: string
  error?: boolean
}

export interface ChatTiming {
  model?: string
  latency_ms: number
  context_route?: string
  context_chars: number
  context_cache_hit: boolean
  finish_reason?: string
  prompt_tokens?: number
  completion_tokens?: number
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
  setSettingsMessage,
  setSettingsTone,
  configured,
  model,
  applySettings,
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
  setSettingsMessage: (message: string) => void
  setSettingsTone: (tone: 'info' | 'ok' | 'error') => void
  configured: boolean
  model: string
  applySettings: (data: ChatStatusPayload) => void
  inputRef: RefObject<HTMLTextAreaElement | null>
}) {
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [question, setQuestion] = useState('')
  const [sending, setSending] = useState(false)
  const [unread, setUnread] = useState(false)
  const [elapsed, setElapsed] = useState(0)
  const [timing, setTiming] = useState<ChatTiming | null>(null)
  const [vendorMismatch, setVendorMismatch] = useState<string | null>(null)

  const openRef = useRef(isOpen)
  const mounted = useRef(true)
  const sendingRef = useRef(false)

  const sourcePreview = mode === 'report' ? preview : undefined
  const revision = snapshot?.mode === mode ? snapshot.revision : 'empty'
  const chatVendor = sourcePreview?.vendor || vendor || 'firewall'
  const chatFilename = filename || sourcePreview?.source_evidence?.source_name || 'config'
  const statePath = sourcePreview
    ? chatStatePath(chatVendor, chatFilename, sourcePreview.source_digest ?? undefined, sourcePreview.evidence_id ?? undefined)
    : workspaceChatStatePath(mode, revision)

  const resetConversation = useCallback((clearQuestion = false) => {
    setMessages([])
    setTiming(null)
    setVendorMismatch(null)
    if (clearQuestion) setQuestion('')
  }, [])

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  useEffect(() => {
    openRef.current = isOpen
  }, [isOpen])

  const hasUnread = unread && !isOpen
  useEffect(() => {
    onStatusChange?.(sending ? 'processing' : hasUnread ? 'unread' : 'idle')
  }, [onStatusChange, sending, hasUnread])

  useEffect(() => {
    if (!sending) return
    const started = Date.now()
    const timer = window.setInterval(() => setElapsed(Math.max(1, Math.round((Date.now() - started) / 1000))), 1000)
    return () => window.clearInterval(timer)
  }, [sending])

  useEffect(() => {
    let active = true
    void (async () => {
      try {
        const data = await loadChatState(statePath)
        if (!active || !mounted.current) return
        applySettings(data)
        setMessages(Array.isArray(data.history) ? data.history : [])
        setVendorMismatch(data.vendor_mismatch ?? null)
        setSettingsReady(true)
      } catch (cause) {
        if (!active || !mounted.current) return
        setSettingsTone('error')
        setSettingsMessage(cause instanceof Error ? cause.message : 'Could not load AI settings.')
      }
    })()
    return () => {
      active = false
    }
  }, [applySettings, setSettingsMessage, setSettingsReady, setSettingsTone, settingsLoadAttempt, statePath])

  const sendMessage = useCallback(
    async (text?: string) => {
      const prompt = (text ?? question).trim()
      if (!prompt || !settingsReady || !configured || sendingRef.current) return
      sendingRef.current = true
      setSending(true)
      setElapsed(0)
      setUnread(false)
      setQuestion('')
      setMessages((current) => [...current, { role: 'user', content: prompt }])
      try {
        const data = await sendChatMessage({
          question: prompt,
          vendor: chatVendor,
          filename: chatFilename,
          workspace_mode: mode,
          workspace_snapshot: snapshot?.mode === mode ? snapshot.fields : undefined,
          source_digest: sourcePreview?.source_digest ?? undefined,
          evidence_id: sourcePreview?.evidence_id ?? undefined,
          preview: sourcePreview?.source_digest ? undefined : sourcePreview,
          model,
          scopeKey: statePath,
        })
        if (!mounted.current) return
        applySettings(data)
        if (data.ok && data.reply) {
          setMessages((current) => [...current, { role: 'assistant', content: data.reply! }])
          setVendorMismatch(data.vendor_mismatch ?? null)
          if (data.diagnostics) {
            setTiming({
              model: data.diagnostics.model,
              latency_ms: data.diagnostics.latency_ms ?? 0,
              context_route: data.diagnostics.context_route,
              context_chars: data.diagnostics.context_chars ?? 0,
              context_cache_hit: Boolean(data.diagnostics.context_cache_hit),
              finish_reason: data.diagnostics.finish_reason,
              prompt_tokens: data.diagnostics.prompt_tokens,
              completion_tokens: data.diagnostics.completion_tokens,
            })
          }
          if (!openRef.current) setUnread(true)
        } else {
          setMessages((current) => [
            ...current,
            { role: 'assistant', content: data.error || 'AI request failed.', error: true },
          ])
        }
      } catch (cause) {
        if (!mounted.current) return
        setMessages((current) => [
          ...current,
          { role: 'assistant', content: cause instanceof Error ? cause.message : 'AI request failed.', error: true },
        ])
      } finally {
        sendingRef.current = false
        if (mounted.current) {
          setSending(false)
          if (openRef.current) inputRef.current?.focus()
        }
      }
    },
    [
      applySettings,
      chatFilename,
      chatVendor,
      configured,
      inputRef,
      mode,
      model,
      question,
      settingsReady,
      snapshot,
      sourcePreview,
      statePath,
    ],
  )

  const clearConversation = useCallback(async () => {
    if (sendingRef.current) return
    try {
      const data = await clearChatConversation()
      if (!mounted.current) return
      applySettings(data)
      resetConversation(true)
    } catch {
      /* Leave current messages visible if clear fails. */
    }
  }, [applySettings, resetConversation])

  return {
    sourcePreview,
    chatFilename,
    messages,
    question,
    setQuestion,
    sending,
    elapsed,
    timing,
    vendorMismatch,
    sendMessage,
    clearConversation,
    resetConversation,
  }
}
