import { useId, useState } from 'react'
import { AlertBox } from '../../components/common/AlertBox'
import { Button } from '../../components/common/Button'
import { PropertyTable } from '../../components/common/PropertyTable'
import { StatusText } from '../../components/common/StatusText'
import { CHAT_PROVIDER_LABEL, type GoogleAISettings } from './useChatSettings'
import styles from './ConfigChatWidget.module.css'

export function ApiKeyInputControl({
  busy,
  configured,
  onSave,
}: {
  busy: boolean
  configured: boolean
  onSave: (apiKey: string) => Promise<boolean>
}) {
  const inputId = useId()
  const [value, setValue] = useState('')

  const submit = async () => {
    const trimmed = value.trim()
    if (!trimmed || busy) return
    const ok = await onSave(trimmed)
    if (ok) setValue('')
  }

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        void submit()
      }}
      className={styles.keyForm}
    >
      <input
        id={inputId}
        type="password"
        className={styles.input}
        autoComplete="off"
        spellCheck={false}
        value={value}
        disabled={busy}
        aria-label={configured ? 'Replace Google AI API key' : 'Google AI API key'}
        placeholder={configured ? 'Paste new Gemini API key' : 'Paste Gemini API key'}
        onChange={(event) => setValue(event.target.value)}
      />
      <Button type="submit" variant={configured ? 'outline' : 'primary'} className={styles.send} disabled={busy || !value.trim()}>
        {configured ? 'Update key' : 'Save & verify'}
      </Button>
    </form>
  )
}

export function ChatSettingsDrawer({
  settings,
  busy,
  message,
  tone,
  onSaveKey,
  onRemove,
}: {
  settings: GoogleAISettings
  busy: boolean
  message: string
  tone: 'info' | 'ok' | 'error'
  onSaveKey: (apiKey: string) => Promise<boolean>
  onRemove: () => void
}) {
  return (
    <div id="fw-chat-key-drawer" className={styles.settingsBody}>
      <div className={styles.settingsProvider}>
        <h3>{CHAT_PROVIDER_LABEL}</h3>
        <span className={styles.settingsHint}>
          Enter your Gemini API key once. Switch models directly from the chat bar.
        </span>
      </div>

      <PropertyTable
        items={[
          { label: 'Provider', value: CHAT_PROVIDER_LABEL },
          {
            label: 'API key',
            value: (
              <StatusText tone={settings.configured ? 'allow' : 'neutral'}>
                {settings.configured ? 'Configured' : 'Not configured'}
              </StatusText>
            ),
          },
          {
            label: 'Storage',
            value: settings.canRemember ? 'Windows DPAPI' : 'Session memory',
          },
        ]}
      />

      <hr className={styles.settingsDivider} />

      <div className={styles.settingsProvider}>
        <span className={styles.settingsHint}>
          {settings.configured ? 'Replace API key' : 'API key'}
        </span>
        <ApiKeyInputControl busy={busy} configured={settings.configured} onSave={onSaveKey} />
      </div>

      {settings.configured && (
        <div className={styles.settingsActions}>
          <Button type="button" variant="text" className={styles.dangerAction} disabled={busy} onClick={onRemove}>
            Remove key
          </Button>
        </div>
      )}

      {message && (
        <AlertBox tone={tone === 'error' ? 'danger' : tone === 'ok' ? 'success' : 'info'} compact>
          {message}
        </AlertBox>
      )}
    </div>
  )
}
