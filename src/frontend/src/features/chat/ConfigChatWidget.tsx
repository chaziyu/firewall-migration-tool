import { useEffect, useRef, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import type { SourcePreviewData } from '../source/types'
import { CHAT_LABELS } from './chatModes'
import type { ChatMode, ToolChatSnapshot } from './workspaceChatContext'
import { CHAT_PROVIDER_LABEL, useChatSettings, type KeyStatus } from './useChatSettings'
import { useChatSession, type ChatMessage } from './useChatSession'
import { ChatSettingsDrawer } from './ChatSettings'
import { ChatMessages } from './ChatMessages'
import styles from './ConfigChatWidget.module.css'

export type { ChatMessage, KeyStatus }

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
    setSettingsLoadAttempt: settings.setSettingsLoadAttempt,
    setSettingsMessage: settings.setSettingsMessage,
    setSettingsOpen: settings.setSettingsOpen,
    settingsInFlight: settings.settingsInFlight,
    keyStatus: settings.provider.keyStatus,
    ctcAvailable: settings.provider.ctcAvailable,
    applySettings: settings.applySettings,
    runSettingsAction: settings.runSettingsAction,
    inputRef,
  })

  const { sending: sessionSending, resetConversation: sessionReset } = session
  useEffect(() => {
    sendingRef.current = sessionSending
    resetConversationRef.current = () => sessionReset()
  }, [sessionSending, sessionReset])

  const busy = session.sending || settings.settingsBusy || session.waitingForSession
  const showingSettings = settings.settingsOpen && settings.readyToChat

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
    else if (settings.readyToChat) inputRef.current?.focus()
  }, [isOpen, settings.readyToChat, showingSettings])

  useEffect(() => {
    const input = inputRef.current
    if (!input) return
    input.style.height = 'auto'
    input.style.height = Math.min(input.scrollHeight + 2, 96) + 'px'
  }, [session.question, isOpen, settings.readyToChat, showingSettings])

  const privacyNotice = settings.provider.ctcInsecureHttp ? (
    <AlertBox tone="warn" compact>
      HTTP test mode · Token and config summary unencrypted. Use approved non-sensitive test data.
    </AlertBox>
  ) : (
    <p className={styles.privacyText} role="note">
      Questions and {session.sourcePreview ? 'redacted configuration summaries' : 'limited workspace metadata'} sent to {CHAT_PROVIDER_LABEL} · Do not paste secrets.
    </p>
  )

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
          onCancel={(e) => { e.preventDefault(); setIsOpen(false) }}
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
                  <h2 id="fw-chat-title" className={styles.title}>Settings</h2>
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
                  <h2 id="fw-chat-title" className={styles.title}>CTC AI</h2>
                  <div className={styles.subtitle} title={filename}>
                    {CHAT_LABELS[mode]}{session.sourcePreview ? ` · ${session.chatFilename}` : snapshot?.mode === mode ? ' · Summary only' : ' · No result context'}
                  </div>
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
                    disabled={busy || !settings.readyToChat}
                    onClick={() => void session.clearConversation()}
                  >
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>
                  </Button>
                  <Button
                    type="button"
                    id="fw-chat-key-toggle"
                    variant="outline"
                    size="compact"
                    iconOnly
                    aria-label="Provider settings"
                    title="Provider settings"
                    disabled={busy || !settings.readyToChat}
                    aria-expanded={showingSettings}
                    aria-controls="fw-chat-key-drawer"
                    onClick={() => { settings.setSettingsMessage(''); settings.setSettingsOpen(true) }}
                  >
                    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                      <path d="M4 6h16M4 12h16M4 18h16"/>
                      <circle cx="8" cy="6" r="2" fill="var(--surface)"/>
                      <circle cx="15" cy="12" r="2" fill="var(--surface)"/>
                      <circle cx="10" cy="18" r="2" fill="var(--surface)"/>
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
            <>
              <div className={styles.settingsBody}>
                <ChatSettingsDrawer
                  provider={settings.provider}
                  busy={busy}
                  settingsReady={settings.settingsReady}
                  showManualKey={settings.showManualKey}
                  keyInput={settings.keyInput}
                  setKeyInput={settings.setKeyInput}
                  remember={settings.remember}
                  setRemember={settings.setRemember}
                  onSaveKey={(value) => void settings.saveApiKey(value)}
                  onImportProvider={(file) => void settings.importProvider(file)}
                  onRemoveProvider={() => void settings.removeProvider()}
                  onTestConnection={() => void settings.testConnection()}
                />
                {settings.settingsMessage && (
                  <AlertBox tone="info" compact>
                    {settings.settingsMessage}
                  </AlertBox>
                )}
                {privacyNotice}
              </div>
              <footer className={styles.settingsFooter}>
                <Button type="button" variant="secondary" onClick={() => settings.setSettingsOpen(false)}>
                  Back to chat
                </Button>
              </footer>
            </>
          ) : (
            <>
              <div className={styles.noticeStack}>
                {settings.settingsMessage && (
                  <AlertBox tone="info" compact>
                    {settings.settingsMessage}
                  </AlertBox>
                )}
                {session.vendorMismatch && (
                  <AlertBox tone="warn" compact>
                    {session.vendorMismatch}
                  </AlertBox>
                )}
                {privacyNotice}
              </div>
              <ChatMessages
                mode={mode}
                hasSourcePreview={Boolean(session.sourcePreview)}
                settingsReady={settings.settingsReady}
                readyToChat={settings.readyToChat}
                waitingForSession={session.waitingForSession}
                settingsMessage={settings.settingsMessage}
                provider={settings.provider}
                showManualKey={settings.showManualKey}
                busy={busy}
                keyInput={settings.keyInput}
                setKeyInput={settings.setKeyInput}
                remember={settings.remember}
                setRemember={settings.setRemember}
                onSaveKey={(value) => void settings.saveApiKey(value)}
                onImportProvider={(file) => void settings.importProvider(file)}
                onRetryLoad={settings.retryLoad}
                messages={session.messages}
                sending={session.sending}
                elapsed={session.elapsed}
                timing={session.timing}
                onSendQuestion={(q) => void session.sendQuestion(q)}
                messagesEndRef={messagesEndRef}
              />
              {settings.readyToChat && (
                <form className={styles.inputBar} onSubmit={(e) => { e.preventDefault(); void session.sendQuestion(session.question) }}>
                  <textarea
                    ref={inputRef}
                    className={styles.input}
                    placeholder="Ask about this workspace..."
                    aria-label="Question"
                    rows={1}
                    title="Enter to send · Shift+Enter for new line"
                    autoComplete="off"
                    disabled={settings.settingsBusy}
                    value={session.question}
                    onChange={(e) => session.setQuestion(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing && e.nativeEvent.keyCode !== 229) {
                        e.preventDefault()
                        void session.sendQuestion(session.question)
                      }
                    }}
                  />
                  <Button
                    type="submit"
                    variant="primary"
                    iconOnly
                    className={styles.send}
                    aria-label="Send question"
                    title="Send (Enter)"
                    disabled={busy || !session.question.trim()}
                  >
                    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <path d="M12 19V5m-6 6 6-6 6 6"/>
                    </svg>
                  </Button>
                </form>
              )}
            </>
          )}
        </dialog>
      )}
    </>
  )
}
