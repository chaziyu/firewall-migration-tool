import { useCallback, useRef, useState } from 'react'
import { chatFetch } from './chatApi'

export interface KeyStatus {
  configured: boolean
  source: string | null
  masked: string | null
  remembered?: boolean
}

export type CapabilityChecks = {
  connection?: boolean
  thinking_requested?: boolean
  reasoning_observed?: boolean
  sampling_sent?: boolean
  tools_verified?: boolean
  structured_verified?: boolean
}

export type ChatSettingsPayload = {
  ctc_available?: boolean
  ctc_import_allowed?: boolean
  ctc_imported?: boolean
  ctc_insecure_http?: boolean
  ctc_reasoning_effort?: string | null
  ctc_inference_profile?: string | null
  ctc_agent_enabled?: boolean
  ctc_capabilities?: CapabilityChecks
  capabilities?: CapabilityChecks
  ctc_generation_tokens?: number | null
  ctc_detailed_generation_tokens?: number | null
  can_remember?: boolean
  key_status?: KeyStatus
  ok?: boolean
  error?: string
  message?: string
}

export interface ProviderSettings {
  ctcAvailable: boolean
  ctcImportAllowed: boolean
  ctcImported: boolean
  ctcInsecureHttp: boolean
  reasoningEffort: string | null
  inferenceProfile: string | null
  agentEnabled: boolean
  capabilities: CapabilityChecks
  generationBudget: string | null
  canRemember: boolean
  keyStatus: KeyStatus
}

export const EMPTY_KEY_STATUS: KeyStatus = { configured: false, source: null, masked: null }

export const DEFAULT_PROVIDER_SETTINGS: ProviderSettings = {
  ctcAvailable: false,
  ctcImportAllowed: false,
  ctcImported: false,
  ctcInsecureHttp: false,
  reasoningEffort: null,
  inferenceProfile: null,
  agentEnabled: false,
  capabilities: {},
  generationBudget: null,
  canRemember: false,
  keyStatus: EMPTY_KEY_STATUS,
}

export const CHAT_PROVIDER_LABEL = 'CTC Internal AI'

function mergeProviderSettings(current: ProviderSettings, data: ChatSettingsPayload): ProviderSettings {
  const next: ProviderSettings = { ...current }
  if (data.ctc_available !== undefined) next.ctcAvailable = data.ctc_available
  if (data.ctc_import_allowed !== undefined) next.ctcImportAllowed = data.ctc_import_allowed
  if (data.ctc_imported !== undefined) next.ctcImported = data.ctc_imported
  if (data.ctc_insecure_http !== undefined) next.ctcInsecureHttp = data.ctc_insecure_http
  if (data.ctc_reasoning_effort !== undefined) next.reasoningEffort = data.ctc_reasoning_effort
  if (data.ctc_inference_profile !== undefined) next.inferenceProfile = data.ctc_inference_profile
  if (data.ctc_capabilities !== undefined) next.capabilities = data.ctc_capabilities
  if (data.ctc_agent_enabled !== undefined) next.agentEnabled = data.ctc_agent_enabled
  if (data.ctc_generation_tokens !== undefined) {
    next.generationBudget = data.ctc_generation_tokens == null
      ? null
      : `${data.ctc_generation_tokens.toLocaleString()} / ${data.ctc_detailed_generation_tokens?.toLocaleString() ?? '—'}`
  }
  if (data.can_remember !== undefined) next.canRemember = data.can_remember
  if (data.key_status) next.keyStatus = data.key_status
  return next
}

export function useChatSettings({
  isSending,
  onConversationReset,
}: {
  isSending: () => boolean
  onConversationReset: () => void
}) {
  const [provider, setProvider] = useState<ProviderSettings>(DEFAULT_PROVIDER_SETTINGS)
  const [remember, setRemember] = useState(false)
  const [keyInput, setKeyInput] = useState('')
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [settingsBusy, setSettingsBusy] = useState(false)
  const [settingsReady, setSettingsReady] = useState(false)
  const [settingsLoadAttempt, setSettingsLoadAttempt] = useState(0)
  const [settingsMessage, setSettingsMessage] = useState('')
  const settingsInFlight = useRef(false)

  const applySettings = useCallback((data: ChatSettingsPayload) => {
    setProvider((current) => mergeProviderSettings(current, data))
    if (data.key_status) {
      setRemember(Boolean(data.key_status.remembered || (!data.key_status.configured && data.can_remember === true)))
    }
  }, [])

  const runSettingsAction = useCallback(async (
    action: () => Promise<void>,
    fallbackMessage: string,
    { requireReady = true, clearMessage = true }: { requireReady?: boolean; clearMessage?: boolean } = {},
  ) => {
    if ((requireReady && !settingsReady) || settingsInFlight.current || isSending()) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    if (clearMessage) setSettingsMessage('')
    try {
      await action()
    } catch {
      setSettingsMessage(fallbackMessage)
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }, [isSending, settingsReady])

  function finishProviderChange(data: ChatSettingsPayload, message: string) {
    applySettings(data)
    setKeyInput('')
    onConversationReset()
    setSettingsOpen(false)
    setSettingsMessage(message)
  }

  async function saveApiKey(value: string | undefined) {
    await runSettingsAction(async () => {
      const res = await chatFetch('/api/chat/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ api_key: value, remember: value ? remember : false }),
      })
      const data = (await res.json()) as ChatSettingsPayload
      if (!res.ok || data.ok === false) {
        setSettingsMessage(data.error || 'Could not save AI settings.')
        return
      }
      finishProviderChange(data, value === '' ? 'Saved credential removed.' : 'Settings saved.')
    }, 'Could not save AI settings.')
  }

  async function importProvider(file: File) {
    if (!provider.ctcImportAllowed) return
    await runSettingsAction(async () => {
      if (!file.name.toLowerCase().endsWith('.json') || file.size < 1 || file.size > 16384) {
        setSettingsMessage('Select a JSON provisioning file up to 16 KB.')
        return
      }
      const payload: unknown = JSON.parse((await file.text()).replace(/^\uFEFF/, ''))
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        setSettingsMessage('Invalid provider JSON.')
        return
      }
      const profile = payload as { base_url?: unknown; model?: unknown }
      if (typeof profile.base_url !== 'string' || typeof profile.model !== 'string' ||
          profile.base_url.length > 2048 || profile.model.length > 256) {
        setSettingsMessage('Invalid endpoint or model in provider JSON.')
        return
      }
      const warning = profile.base_url.toLowerCase().startsWith('http://')
        ? '\nHTTP is unencrypted. Use approved synthetic test data only.' : ''
      if (!window.confirm(
        'Import or replace CTC provider settings for this Windows account?\nEndpoint: '
        + profile.base_url + '\nModel: ' + profile.model + warning
        + '\nOnly import a file supplied by your department.',
      )) return
      const res = await chatFetch('/api/chat/provisioning', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const data = (await res.json()) as ChatSettingsPayload
      if (!res.ok || !data.ok) {
        setSettingsMessage(data.error || 'Provider import failed.')
        return
      }
      finishProviderChange(data, 'Provider imported and saved on this device. Test connection before sending data.')
    }, 'Provider import failed. Check the approved JSON file.')
  }

  async function removeProvider() {
    if (!provider.ctcImported || !settingsReady || settingsInFlight.current || isSending() ||
        !window.confirm('Remove the imported CTC settings and saved token from this Windows account?')) return
    await runSettingsAction(async () => {
      const res = await chatFetch('/api/chat/provisioning', { method: 'DELETE' })
      const data = (await res.json()) as ChatSettingsPayload
      if (!res.ok || !data.ok) {
        setSettingsMessage(data.error || 'Could not remove provider.')
        return
      }
      finishProviderChange(data, 'Imported provider and credential removed.')
    }, 'Could not remove provider.', { clearMessage: false })
  }

  async function testConnection() {
    await runSettingsAction(async () => {
      const res = await chatFetch('/api/chat/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          api_key: keyInput.trim() || undefined,
          capabilities: provider.inferenceProfile === 'gemma' && provider.agentEnabled,
        }),
      })
      const data = (await res.json()) as ChatSettingsPayload
      if (data.capabilities) {
        setProvider((current) => ({ ...current, capabilities: data.capabilities! }))
      }
      setSettingsMessage(
        res.ok && data.ok
          ? (data.capabilities ? 'Capability probe completed.' : 'Connection verified.')
          : data.error || 'Connection failed.',
      )
    }, 'Connection failed.', { requireReady: false })
  }

  const retryLoad = () => {
    setSettingsMessage('')
    setSettingsLoadAttempt((attempt) => attempt + 1)
  }

  return {
    provider,
    remember,
    setRemember,
    keyInput,
    setKeyInput,
    settingsOpen,
    setSettingsOpen,
    settingsBusy,
    settingsReady,
    setSettingsReady,
    settingsLoadAttempt,
    setSettingsLoadAttempt,
    settingsMessage,
    setSettingsMessage,
    settingsInFlight,
    applySettings,
    runSettingsAction,
    saveApiKey,
    importProvider,
    removeProvider,
    testConnection,
    retryLoad,
    readyToChat: settingsReady && provider.keyStatus.configured && provider.ctcAvailable,
    showManualKey: provider.ctcAvailable && !provider.ctcImportAllowed,
  }
}
