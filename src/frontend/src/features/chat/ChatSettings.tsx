import { Button } from '../../components/common/Button'
import { CollapsibleSection } from '../../components/common/CollapsibleSection'
import { FormGrid } from '../../components/common/FormGrid'
import { PropertyTable, type PropertyTableItem } from '../../components/common/PropertyTable'
import { CHAT_PROVIDER_LABEL, type ProviderSettings } from './useChatSettings'
import styles from './ConfigChatWidget.module.css'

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
    <label className={styles.fileButton}>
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
    <FormGrid>
      <label className="ui-form-field" htmlFor="fw-chat-key-input">
        CTC API token
        <div className={styles.keyForm}>
          <input
            type="password"
            id="fw-chat-key-input"
            className={styles.input}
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
          <Button
            type="button"
            variant="primary"
            disabled={busy || !keyInput.trim()}
            onClick={() => onSaveKey(keyInput.trim())}
          >
            Save
          </Button>
        </div>
      </label>
      {canRemember && (
        <label className={styles.rememberCheck}>
          <input type="checkbox" checked={remember} disabled={busy} onChange={(e) => setRemember(e.target.checked)} />
          Remember on this device
        </label>
      )}
      {configured && (
        <Button type="button" variant="secondary" disabled={busy} onClick={() => onSaveKey('')}>
          Clear credential
        </Button>
      )}
    </FormGrid>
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
  const technicalItems: PropertyTableItem[] = []
  if (inferenceProfile) {
    technicalItems.push({ key: 'profile', label: 'Inference profile', value: inferenceProfile })
  }
  if (reasoningEffort) {
    technicalItems.push({
      key: 'reasoning',
      label: inferenceProfile === 'gemma' ? 'Gemma native thinking' : 'Reasoning request',
      value: inferenceProfile === 'gemma'
        ? (reasoningEffort === 'off' ? 'Disabled' : 'Requested')
        : (reasoningEffort === 'off' ? 'Omitted' : `${reasoningEffort} (provider support not verified)`),
    })
  }
  if (inferenceProfile === 'gemma') {
    technicalItems.push({
      key: 'tools',
      label: 'Investigation tools',
      value: !agentEnabled
        ? 'Single-inference mode · Agent tools disabled'
        : capabilities.connection
          ? `Reasoning observed: ${capabilities.reasoning_observed ? 'yes' : 'not reported'} · Tools: ${capabilities.tools_verified ? 'verified' : 'not verified'} · JSON: ${capabilities.structured_verified ? 'verified' : 'not verified'}`
          : 'Test connection to verify optional investigation tools.',
    })
  }
  if (generationBudget) {
    technicalItems.push({ key: 'budget', label: 'Generation budget', value: `${generationBudget} tokens` })
  }

  return (
    <div id="fw-chat-key-drawer" className={styles.settingsProvider}>
      <div className={styles.settingsProvider}>
        <h3>{CHAT_PROVIDER_LABEL}</h3>
        <span className={styles.settingsHint}>
          {keyStatus.remembered ? 'Saved on this device' : 'Current session only'}
        </span>
      </div>

      {ctcImportAllowed ? (
        <div className={styles.settingsActions}>
          <Button type="button" variant="secondary" disabled={busy} onClick={onTestConnection}>
            Test connection
          </Button>
          <ChatImportControl replace={true} disabled={busy || !settingsReady} onImport={onImportProvider} />
          {ctcImported ? (
            <Button type="button" variant="text" className={styles.dangerAction} disabled={busy} onClick={onRemoveProvider}>
              Remove provider
            </Button>
          ) : (
            <Button type="button" variant="text" className={styles.dangerAction} disabled={busy} onClick={() => onSaveKey('')}>
              Clear credential
            </Button>
          )}
        </div>
      ) : (
        <div className={styles.settingsActions}>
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
          <Button type="button" variant="secondary" disabled={busy} onClick={onTestConnection}>
            Test connection
          </Button>
        </div>
      )}

      {technicalItems.length > 0 && (
        <>
          <hr className={styles.settingsDivider} />
          <CollapsibleSection title="Technical details">
            <PropertyTable columns="single" items={technicalItems} />
          </CollapsibleSection>
        </>
      )}
    </div>
  )
}
