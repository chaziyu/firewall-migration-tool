import type { RefObject } from 'react'
import { Button } from '../../components/common/Button'
import { LoadingState } from '../../components/common/LoadingState'
import { renderMarkdownBlocks } from './markdown'
import { CHAT_QUESTIONS } from './chatModes'
import type { ChatMode } from './workspaceChatContext'
import type { ChatMessage, ChatTiming } from './useChatSession'
import { CHAT_PROVIDER_LABEL, type ProviderSettings } from './useChatSettings'
import { ChatImportControl, ChatManualKeyControl } from './ChatSettings'
import styles from './ConfigChatWidget.module.css'

function formatTimingTooltip(timing: ChatTiming): string {
  return [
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
  ].filter(Boolean).join('\n')
}

export function ChatMessages({
  mode,
  hasSourcePreview,
  settingsReady,
  readyToChat,
  waitingForSession,
  settingsMessage,
  provider,
  showManualKey,
  busy,
  keyInput,
  setKeyInput,
  remember,
  setRemember,
  onSaveKey,
  onImportProvider,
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
  readyToChat: boolean
  waitingForSession: boolean
  settingsMessage: string
  provider: ProviderSettings
  showManualKey: boolean
  busy: boolean
  keyInput: string
  setKeyInput: (value: string) => void
  remember: boolean
  setRemember: (checked: boolean) => void
  onSaveKey: (value: string | undefined) => void
  onImportProvider: (file: File) => void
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
          <h3>{waitingForSession ? 'Waiting for the previous AI request…' : settingsMessage ? 'Could not load AI settings' : 'Loading AI settings…'}</h3>
          {waitingForSession && <p role="status">Chat will reconnect automatically when the session is available.</p>}
          {settingsMessage && <Button type="button" variant="secondary" onClick={onRetryLoad}>Retry</Button>}
        </div>
      ) : !readyToChat ? (
        <div className={styles.setup}>
          <h3>Configure {CHAT_PROVIDER_LABEL}</h3>
          {provider.ctcImportAllowed ? (
            <>
              <p>Import the JSON supplied by your department. The profile and token are protected on this device.</p>
              <ChatImportControl replace={false} disabled={busy || !settingsReady} onImport={onImportProvider} />
              <span className={styles.settingsHint}>JSON only · Maximum 16 KB · Windows DPAPI</span>
            </>
          ) : showManualKey ? (
            <>
              <p>Enter your authorized API credential to start chatting.</p>
              <ChatManualKeyControl
                busy={busy}
                keyInput={keyInput}
                setKeyInput={setKeyInput}
                canRemember={provider.canRemember}
                remember={remember}
                setRemember={setRemember}
                configured={provider.keyStatus.configured}
                onSaveKey={onSaveKey}
              />
            </>
          ) : (
            <p>CTC setup is unavailable in this deployment. Launch the authorized Windows application.</p>
          )}
        </div>
      ) : messages.length === 0 && !sending ? (
        <div className={styles.empty}>
          <h3>How can I help?</h3>
          <p>{hasSourcePreview ? 'Analyze the loaded configuration using extracted evidence.' : 'Ask for engineering guidance. Results are limited to available workspace metadata.'}</p>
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
          <div key={idx} className={`${styles.msg} ${msg.role === 'user' ? styles.msgUser : styles.msgAssistant}${msg.error ? ` ${styles.msgError}` : ''}`}>
            {msg.role === 'user' ? msg.content : renderMarkdownBlocks(msg.content)}
          </div>
        ))
      )}
      {sending && <LoadingState label={`Processing request… ${elapsed}s`} />}
      {timing && !sending && (
        <div className={styles.timing} title={formatTimingTooltip(timing)}>
          {timing.truncated || timing.finish_reason === 'length' ? 'Generation limit reached in' : 'Finished in'} {(timing.total_ms / 1000).toFixed(1)}s
        </div>
      )}
      <div ref={messagesEndRef} />
    </div>
  )
}
