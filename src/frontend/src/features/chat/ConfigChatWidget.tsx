import { useEffect, useRef, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import type { SourcePreviewData } from '../source/types'
import type { ChatMode, ToolChatSnapshot } from './workspaceChatContext'
import { useChatSettings } from './useChatSettings'
import { useChatSession, type ChatMessage } from './useChatSession'
import { ChatSettingsDrawer } from './ChatSettings'
import { ChatMessages } from './ChatMessages'
import styles from './ConfigChatWidget.module.css'

export type { ChatMessage }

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

  const messagesEndRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLTextAreaElement>(null)
  const settingsBackRef = useRef<HTMLButtonElement>(null)
  const dialogRef = useRef<HTMLDialogElement>(null)
  const sendingRef = useRef(false)
  const resetConversationRef = useRef<() => void>(() => {})

  const settings = useChatSettings({
    isSending: () => sendingRef.current,
    onConversationReset: () => resetConversationRef.current(),
  })

  const session = useChatSession({
    vendor,
    filename,
    preview,
    mode,
    snapshot,
    isOpen,
    onStatusChange,
    settingsReady: settings.settingsReady,
    setSettingsReady: settings.setSettingsReady,
    settingsLoadAttempt: settings.settingsLoadAttempt,
    setSettingsMessage: settings.setSettingsMessage,
    setSettingsTone: settings.setSettingsTone,
    configured: settings.settings.configured,
    model: settings.settings.model,
    applySettings: settings.applySettings,
    inputRef,
  })

  const { sending: sessionSending, resetConversation: sessionReset } = session
  useEffect(() => {
    sendingRef.current = sessionSending
    resetConversationRef.current = () => sessionReset()
  }, [sessionSending, sessionReset])

  const busy = session.sending || settings.settingsBusy
  const readyToChat = settings.settingsReady && settings.settings.configured
  const showingSettings = settings.settingsOpen && settings.settingsReady

  useEffect(() => {
    if (!showingSettings) messagesEndRef.current?.scrollIntoView({ block: 'end' })
  }, [session.messages, session.sending, isOpen, showingSettings])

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
    if (!isOpen) return
    if (showingSettings) settingsBackRef.current?.focus()
    else if (readyToChat) inputRef.current?.focus()
  }, [isOpen, readyToChat, showingSettings])

  useEffect(() => {
    const input = inputRef.current
    if (!input) return
    input.style.height = 'auto'
    input.style.height = Math.min(input.scrollHeight + 2, 96) + 'px'
  }, [session.question, isOpen, readyToChat, showingSettings])

  return (
    <>
      {!hideFloatingTrigger && (
        <button
          type="button"
          id="fw-chat-fab"
          className={styles.fab}
          aria-expanded={isOpen}
          aria-label="Ask AI about this workspace"
          title="Ask AI about this workspace"
          onClick={() => setIsOpen((current) => !current)}
        >
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
          </svg>
        </button>
      )}
      {isOpen && (
        <dialog
          ref={dialogRef}
          id="fw-chat-panel"
          className={`fw-chat-panel ${styles.panel}`}
          aria-labelledby="fw-chat-title"
          onCancel={(e) => {
            e.preventDefault()
            setIsOpen(false)
          }}
        >
          <header className={styles.header}>
            {showingSettings ? (
              <>
                <div className={styles.headerLeading}>
                  <Button
                    ref={settingsBackRef}
                    type="button"
                    variant="outline"
                    size="compact"
                    iconOnly
                    aria-label="Back to chat"
                    title="Back to chat"
                    onClick={() => settings.setSettingsOpen(false)}
                  >
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M19 12H5m6 6-6-6 6-6" />
                    </svg>
                  </Button>
                  <h2 id="fw-chat-title" className={styles.title}>
                    AI Settings
                  </h2>
                </div>
                <div className={styles.controls}>
                  <Button
                    type="button"
                    id="fw-chat-close"
                    variant="outline"
                    size="compact"
                    iconOnly
                    aria-label="Close chat assistant"
                    title="Close (Esc)"
                    onClick={() => setIsOpen(false)}
                  >
                    ×
                  </Button>
                </div>
              </>
            ) : (
              <>
                <div className={styles.heading}>
                  <h2 id="fw-chat-title" className={styles.title}>
                    AI Assistant - Google Gemini (Do not paste secrets.)
                  </h2>
                </div>
                <div className={styles.controls}>
                  <Button
                    type="button"
                    id="fw-chat-clear"
                    variant="outline"
                    size="compact"
                    iconOnly
                    aria-label="New chat"
                    title="New chat"
                    disabled={busy || !readyToChat}
                    onClick={() => void session.clearConversation()}
                  >
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                      <path d="M12 5v14M5 12h14" />
                    </svg>
                  </Button>
                  <Button
                    type="button"
                    id="fw-chat-key-toggle"
                    variant="outline"
                    size="compact"
                    iconOnly
                    aria-label="AI settings"
                    title="AI settings"
                    disabled={busy || !settings.settingsReady}
                    aria-expanded={showingSettings}
                    aria-controls="fw-chat-key-drawer"
                    onClick={() => {
                      settings.setSettingsMessage('')
                      settings.setSettingsOpen(true)
                    }}
                  >
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                      <path d="M4 6h16M4 12h16M4 18h16" />
                      <circle cx="8" cy="6" r="2" fill="var(--surface)" />
                      <circle cx="15" cy="12" r="2" fill="var(--surface)" />
                      <circle cx="10" cy="18" r="2" fill="var(--surface)" />
                    </svg>
                  </Button>
                  <Button
                    type="button"
                    id="fw-chat-close"
                    variant="outline"
                    size="compact"
                    iconOnly
                    aria-label="Close chat assistant"
                    title="Close (Esc)"
                    onClick={() => setIsOpen(false)}
                  >
                    ×
                  </Button>
                </div>
              </>
            )}
          </header>

          {showingSettings ? (
            <ChatSettingsDrawer
              settings={settings.settings}
              busy={busy}
              message={settings.settingsMessage}
              tone={settings.settingsTone}
              onSaveKey={(apiKey) => settings.saveApiKey(apiKey)}
              onRemove={() => void settings.removeCredentials()}
            />
          ) : (
            <>
              {session.vendorMismatch && (
                <div className={styles.noticeStack}>
                  <AlertBox tone="warn" compact>
                    {session.vendorMismatch}
                  </AlertBox>
                </div>
              )}
              <ChatMessages
                mode={mode}
                hasSourcePreview={Boolean(session.sourcePreview)}
                settingsReady={settings.settingsReady}
                settings={settings.settings}
                settingsMessage={settings.settingsMessage}
                settingsTone={settings.settingsTone}
                busy={busy}
                onSaveKey={(apiKey) => settings.saveApiKey(apiKey)}
                onRetryLoad={() => settings.setSettingsLoadAttempt((attempt) => attempt + 1)}
                messages={session.messages}
                sending={session.sending}
                elapsed={session.elapsed}
                timing={session.timing}
                onSendQuestion={(q) => void session.sendMessage(q)}
                messagesEndRef={messagesEndRef}
              />
              {readyToChat && (
                <div className={styles.inputBar}>
                  {settings.settings.models.length > 0 && (
                    <select
                      aria-label="Gemini model"
                      title="Select Gemini model"
                      className={styles.send}
                      style={{
                        height: 'var(--control-height)',
                        padding: '0 var(--space-2)',
                        borderRadius: 'var(--radius-sm)',
                        border: 'var(--border-width) solid var(--line-strong)',
                        background: 'var(--bg-input)',
                        color: 'var(--text-main)',
                        fontSize: 'var(--font-size-small)',
                        maxWidth: '150px',
                      }}
                      value={settings.settings.model}
                      disabled={busy}
                      onChange={(event) => void settings.changeModel(event.target.value)}
                    >
                      {settings.settings.models.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.id === 'gemini-4-helium'
                            ? 'Helium'
                            : item.id === 'gemini-4-hydrogen'
                              ? 'Hydrogen'
                              : item.id === 'gemini-flash-lite-latest'
                                ? 'Flash-Lite'
                                : item.label}
                        </option>
                      ))}
                    </select>
                  )}
                  <textarea
                    ref={inputRef}
                    rows={1}
                    className={styles.input}
                    value={session.question}
                    disabled={busy}
                    placeholder="Ask a question about this workspace…"
                    aria-label="Message"
                    onChange={(event) => session.setQuestion(event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing) {
                        event.preventDefault()
                        void session.sendMessage()
                      }
                    }}
                  />
                  <Button
                    type="button"
                    variant="primary"
                    className={styles.send}
                    disabled={busy || !session.question.trim()}
                    onClick={() => void session.sendMessage()}
                  >
                    Send
                  </Button>
                </div>
              )}
            </>
          )}
        </dialog>
      )}
    </>
  )
}
