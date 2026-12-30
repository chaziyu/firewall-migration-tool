import type { RefObject } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { LoadingState } from '../../components/common/LoadingState'
import { renderMarkdownBlocks } from './markdown'
import { CHAT_QUESTIONS } from './chatModes'
import type { ChatMode } from './workspaceChatContext'
import type { ChatMessage, ChatTiming } from './useChatSession'
import { CHAT_PROVIDER_LABEL, type GoogleAISettings } from './useChatSettings'
import { ApiKeyInputControl } from './ChatSettings'
import styles from './ConfigChatWidget.module.css'

function formatTimingTooltip(timing: ChatTiming): string {
  return [
    timing.model ? `Model: ${timing.model}` : '',
    timing.context_route ? `Context route: ${timing.context_route}` : '',
    `Context: ${timing.context_chars.toLocaleString()} chars${timing.context_cache_hit ? ' (cache hit)' : ''}`,
    timing.prompt_tokens != null ? `Input tokens: ${timing.prompt_tokens.toLocaleString()}` : '',
    timing.completion_tokens != null ? `Completion tokens: ${timing.completion_tokens.toLocaleString()}` : '',
    timing.finish_reason ? `Finish: ${timing.finish_reason}` : '',
  ]
    .filter(Boolean)
    .join('\n')
}

export function ChatMessages({
  mode,
  hasSourcePreview,
  settingsReady,
  settings,
  settingsMessage,
  settingsTone = 'info',
  busy,
  onSaveKey,
  onRetryLoad,
  messages,
  sending,
  elapsed,
  timing,
  onSendQuestion,
  messagesEndRef,
}: {
  mode: ChatMode
  hasSourcePreview: boolean
  settingsReady: boolean
  settings: GoogleAISettings
  settingsMessage: string
  settingsTone?: 'info' | 'ok' | 'error'
  busy: boolean
  onSaveKey: (apiKey: string) => Promise<boolean>
  onRetryLoad: () => void
  messages: ChatMessage[]
  sending: boolean
  elapsed: number
  timing: ChatTiming | null
  onSendQuestion: (question: string) => void
  messagesEndRef: RefObject<HTMLDivElement | null>
}) {
  return (
    <div className={styles.messages} aria-label="Conversation">
      {!settingsReady ? (
        <div className={styles.setup}>
          <h3>{settingsMessage ? 'Could not load AI settings' : 'Loading AI settings…'}</h3>
          {settingsMessage && (
            <Button type="button" variant="secondary" onClick={onRetryLoad}>
              Retry
            </Button>
          )}
        </div>
      ) : !settings.configured ? (
        <div className={styles.setup}>
          <h3>Connect {CHAT_PROVIDER_LABEL}</h3>
          <p>Paste your Google AI API key once. Available Gemini models are fetched automatically after verification.</p>
          <ApiKeyInputControl busy={busy} configured={false} onSave={onSaveKey} />
          {settingsMessage && (
            <AlertBox tone={settingsTone === 'error' ? 'danger' : settingsTone === 'ok' ? 'success' : 'info'} compact>
              {settingsMessage}
            </AlertBox>
          )}
          <span className={styles.settingsHint}>
            {settings.canRemember ? 'Saved once with Windows DPAPI' : 'Kept in tab session memory only'}
          </span>
        </div>
      ) : messages.length === 0 && !sending ? (
        <div className={styles.empty}>
          <h3>How can I help?</h3>
          <p>
            {hasSourcePreview
              ? 'Analyze the loaded configuration using redacted extracted evidence.'
              : 'Ask for engineering guidance. Results are limited to available workspace metadata.'}
          </p>
          <div className={styles.suggestions}>
            {CHAT_QUESTIONS[mode].map((suggestion) => (
              <Button
                key={suggestion}
                type="button"
                variant="outline"
                className={styles.suggestion}
                disabled={busy}
                onClick={() => onSendQuestion(suggestion)}
              >
                {suggestion}
              </Button>
            ))}
          </div>
        </div>
      ) : (
        messages.map((msg, idx) => (
          <div
            key={idx}
            className={`${styles.msg} ${msg.role === 'user' ? styles.msgUser : styles.msgAssistant}${msg.error ? ` ${styles.msgError}` : ''}`}
          >
            {msg.role === 'user' ? msg.content : renderMarkdownBlocks(msg.content)}
          </div>
        ))
      )}
      {sending && <LoadingState label={`Processing request… ${elapsed}s`} />}
      {timing && !sending && (
        <div className={styles.timing} title={formatTimingTooltip(timing)}>
          {timing.finish_reason === 'length' ? 'Generation limit reached in' : 'Finished in'}{' '}
          {(timing.latency_ms / 1000).toFixed(1)}s
        </div>
      )}
      <div ref={messagesEndRef} />
    </div>
  )
}
