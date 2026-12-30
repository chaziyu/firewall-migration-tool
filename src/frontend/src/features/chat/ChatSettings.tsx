import { CHAT_PROVIDER_LABEL, type ProviderSettings } from './useChatSettings'

export function ChatImportControl({
  replace,
  disabled,
  onImport,
}: {
  replace: boolean
  disabled: boolean
  onImport: (file: File) => void
}) {
  return (
    <label className="fw-chat-file-button">
      {replace ? 'Replace provider JSON' : 'Import provider JSON'}
      <input
        id="fw-chat-provider-file"
        type="file"
        accept=".json,application/json"
        aria-label={replace ? 'Replace provider JSON' : 'Import provider JSON'}
        disabled={disabled}
        onChange={(e) => {
          const file = e.currentTarget.files?.[0]
          e.currentTarget.value = ''
          if (file) onImport(file)
        }}
      />
    </label>
  )
}

export function ChatManualKeyControl({
  busy,
  keyInput,
  setKeyInput,
  canRemember,
  remember,
  setRemember,
  configured,
  onSaveKey,
}: {
  busy: boolean
  keyInput: string
  setKeyInput: (value: string) => void
  canRemember: boolean
  remember: boolean
  setRemember: (checked: boolean) => void
  configured: boolean
  onSaveKey: (value: string | undefined) => void
}) {
  return (
    <>
      <label className="fw-chat-key-label" htmlFor="fw-chat-key-input">CTC API token</label>
      <div className="fw-chat-key-form">
        <input
          type="password"
          id="fw-chat-key-input"
          className="fw-chat-input"
          placeholder="Enter authorized API token"
          autoComplete="off"
          value={keyInput}
          disabled={busy}
          onChange={(e) => setKeyInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && !e.nativeEvent.isComposing && e.nativeEvent.keyCode !== 229 && keyInput.trim()) {
              e.preventDefault()
              onSaveKey(keyInput.trim())
            }
          }}
        />
        <button
          type="button"
          className="fw-chat-btn-primary"
          disabled={busy || !keyInput.trim()}
          onClick={() => onSaveKey(keyInput.trim())}
        >
          Save
        </button>
      </div>
      {canRemember && (
        <label className="fw-chat-key-hint">
          <input type="checkbox" checked={remember} disabled={busy} onChange={(e) => setRemember(e.target.checked)} /> Remember on this device
        </label>
      )}
      {configured && (
        <button type="button" className="fw-chat-btn-secondary" disabled={busy} onClick={() => onSaveKey('')}>
          Clear credential
        </button>
      )}
    </>
  )
}

export function ChatSettingsDrawer({
  provider,
  busy,
  settingsReady,
  showManualKey,
  keyInput,
  setKeyInput,
  remember,
  setRemember,
  onSaveKey,
  onImportProvider,
  onRemoveProvider,
  onTestConnection,
}: {
  provider: ProviderSettings
  busy: boolean
  settingsReady: boolean
  showManualKey: boolean
  keyInput: string
  setKeyInput: (value: string) => void
  remember: boolean
  setRemember: (checked: boolean) => void
  onSaveKey: (value: string | undefined) => void
  onImportProvider: (file: File) => void
  onRemoveProvider: () => void
  onTestConnection: () => void
}) {
  const { reasoningEffort, inferenceProfile, agentEnabled, capabilities, generationBudget, ctcImportAllowed, ctcImported, keyStatus, canRemember } = provider
  return (
    <div id="fw-chat-key-drawer" className="fw-chat-key-drawer">
      <div className="fw-chat-key-row">
        <strong>{CHAT_PROVIDER_LABEL}</strong>
        <span className="fw-chat-key-hint">{keyStatus.remembered ? 'Saved on this device' : 'Current session only'}</span>
      </div>
      {reasoningEffort && (
        <div className="fw-chat-key-hint">
          {inferenceProfile === 'gemma'
            ? 'Gemma native thinking: ' + (reasoningEffort === 'off' ? 'disabled' : 'requested')
            : 'Reasoning request: ' + (reasoningEffort === 'off' ? 'omitted' : reasoningEffort + ' (provider support not verified)')}
        </div>
      )}
      {inferenceProfile === 'gemma' && (
        <div className="fw-chat-key-hint">
          {!agentEnabled
            ? 'Single-inference mode · Agent tools disabled'
            : capabilities.connection
              ? 'Probe — reasoning observed: ' + (capabilities.reasoning_observed ? 'yes' : 'not reported')
                + ' · Tools: ' + (capabilities.tools_verified ? 'verified' : 'not verified')
                + ' · JSON: ' + (capabilities.structured_verified ? 'verified' : 'not verified')
              : 'Test connection to verify optional investigation tools.'}
        </div>
      )}
      {generationBudget && <div className="fw-chat-key-hint">Generation budget: {generationBudget} tokens</div>}
      {ctcImportAllowed ? (
        <div className="fw-chat-settings-actions">
          <ChatImportControl replace={true} disabled={busy || !settingsReady} onImport={onImportProvider} />
          <button type="button" className="fw-chat-btn-secondary" disabled={busy} onClick={onTestConnection}>Test connection</button>
          {ctcImported ? (
            <button type="button" className="fw-chat-btn-secondary fw-chat-danger" disabled={busy} onClick={onRemoveProvider}>Remove provider</button>
          ) : (
            <button type="button" className="fw-chat-btn-secondary" disabled={busy} onClick={() => onSaveKey('')}>Clear credential</button>
          )}
        </div>
      ) : (
        <>
          {showManualKey && (
            <ChatManualKeyControl
              busy={busy}
              keyInput={keyInput}
              setKeyInput={setKeyInput}
              canRemember={canRemember}
              remember={remember}
              setRemember={setRemember}
              configured={keyStatus.configured}
              onSaveKey={onSaveKey}
            />
          )}
          <button type="button" className="fw-chat-btn-secondary" disabled={busy} onClick={onTestConnection}>Test connection</button>
        </>
      )}
    </div>
  )
}
