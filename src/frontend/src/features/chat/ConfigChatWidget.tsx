import { useEffect, useRef, useState } from 'react'
import type { SourcePreviewData } from '../source/types'
import { CHAT_LABELS } from './chatModes'
import type { ChatMode, ToolChatSnapshot } from './workspaceChatContext'
import { CHAT_PROVIDER_LABEL, useChatSettings, type KeyStatus } from './useChatSettings'
import { useChatSession, type ChatMessage } from './useChatSession'
import { ChatSettingsDrawer } from './ChatSettings'
import { ChatMessages } from './ChatMessages'
import './ConfigChatWidget.css'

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

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ block: 'end' })
  }, [session.messages, session.sending, isOpen])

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
    if (isOpen && settings.readyToChat && !settings.settingsOpen) inputRef.current?.focus()
  }, [isOpen, settings.readyToChat, settings.settingsOpen])

  useEffect(() => {
    const input = inputRef.current
    if (!input) return
    input.style.height = 'auto'
    input.style.height = Math.min(input.scrollHeight + 2, 96) + 'px'
  }, [session.question, isOpen, settings.readyToChat])

  return (
    <>
      {!hideFloatingTrigger && (
        <button
          type="button"
          id="fw-chat-fab"
          className="fw-chat-fab"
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
          className="fw-chat-panel"
          aria-labelledby="fw-chat-title"
          onCancel={(e) => { e.preventDefault(); setIsOpen(false) }}
        >
          <header className="fw-chat-header">
            <div className="fw-chat-heading">
              <h2 id="fw-chat-title" className="fw-chat-header-title">CTC AI</h2>
              <div className="fw-chat-header-sub" title={filename}>
                {CHAT_LABELS[mode]}{session.sourcePreview ? ` · ${session.chatFilename}` : snapshot?.mode === mode ? ' · Summary only' : ' · No result context'}
              </div>
            </div>
            <div className="fw-chat-controls">
              <button
                type="button"
                id="fw-chat-clear"
                className="fw-chat-icon-btn"
                aria-label="New chat"
                title="New chat"
                disabled={busy || !settings.readyToChat}
                onClick={() => void session.clearConversation()}
              >
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>
              </button>
              <button
                type="button"
                id="fw-chat-key-toggle"
                className="fw-chat-icon-btn"
                aria-label="Provider settings"
                title="Provider settings"
                disabled={busy || !settings.readyToChat}
                aria-expanded={settings.settingsOpen && settings.readyToChat}
                aria-controls="fw-chat-key-drawer"
                onClick={() => { settings.setSettingsMessage(''); settings.setSettingsOpen((current) => !current) }}
              >
                <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" aria-hidden="true">
                  <path d="M4 6h16M4 12h16M4 18h16"/>
                  <circle cx="8" cy="6" r="2" fill="var(--surface)"/>
                  <circle cx="15" cy="12" r="2" fill="var(--surface)"/>
                  <circle cx="10" cy="18" r="2" fill="var(--surface)"/>
                </svg>
              </button>
              <button
                type="button"
                id="fw-chat-close"
                className="fw-chat-icon-btn"
                aria-label="Close chat assistant"
                title="Close (Esc)"
                onClick={() => setIsOpen(false)}
              >
                ✕
              </button>
            </div>
          </header>
          {settings.settingsOpen && settings.readyToChat && (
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
          )}
          {settings.settingsMessage && <div className="fw-chat-settings-message" role="status">{settings.settingsMessage}</div>}
          {session.vendorMismatch && <div className="fw-chat-mismatch">{session.vendorMismatch}</div>}
          <div className="fw-chat-privacy-notice" role={settings.provider.ctcInsecureHttp ? 'alert' : 'note'}>
            {settings.provider.ctcInsecureHttp
              ? 'HTTP test mode · Token and config summary unencrypted. Use approved non-sensitive test data.'
              : <>Questions and {session.sourcePreview ? 'redacted configuration summaries' : 'limited workspace metadata'} sent to {CHAT_PROVIDER_LABEL} · Do not paste secrets.</>}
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
            <form className="fw-chat-input-bar" onSubmit={(e) => { e.preventDefault(); void session.sendQuestion(session.question) }}>
              <textarea
                ref={inputRef}
                className="fw-chat-input"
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
              <button
                type="submit"
                className="fw-chat-btn-primary fw-chat-send"
                aria-label="Send question"
                title="Send (Enter)"
                disabled={busy || !session.question.trim()}
              >
                <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M12 19V5m-6 6 6-6 6 6"/>
                </svg>
              </button>
            </form>
          )}
        </dialog>
      )}
    </>
  )
}
