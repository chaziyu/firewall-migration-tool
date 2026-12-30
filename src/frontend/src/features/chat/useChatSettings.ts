import { useCallback, useRef, useState } from 'react'
import {
  GOOGLE_AI_DEFAULT_MODEL,
  GOOGLE_AI_FALLBACK_MODELS,
  removeGoogleApiKey,
  saveGoogleApiKey,
  selectGoogleModel,
  type ChatModelOption,
  type ChatStatusPayload,
} from './chatApi'

export const CHAT_PROVIDER_LABEL = 'Google AI (Gemini)'

export interface GoogleAISettings {
  configured: boolean
  model: string
  models: ChatModelOption[]
  canRemember: boolean
}

const DEFAULT_SETTINGS: GoogleAISettings = {
  configured: false,
  model: GOOGLE_AI_DEFAULT_MODEL,
  models: GOOGLE_AI_FALLBACK_MODELS,
  canRemember: false,
}

export function useChatSettings({
  isSending,
  onConversationReset,
}: {
  isSending: () => boolean
  onConversationReset: () => void
}) {
  const [settings, setSettings] = useState<GoogleAISettings>(DEFAULT_SETTINGS)
  const [settingsReady, setSettingsReady] = useState(false)
  const [settingsLoadAttempt, setSettingsLoadAttempt] = useState(0)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [settingsBusy, setSettingsBusy] = useState(false)
  const [settingsMessage, setSettingsMessage] = useState('')
  const [settingsTone, setSettingsTone] = useState<'info' | 'ok' | 'error'>('info')
  const settingsInFlight = useRef(false)

  const applySettings = useCallback((data: ChatStatusPayload) => {
    setSettings({
      configured: Boolean(data.configured),
      model: data.model || GOOGLE_AI_DEFAULT_MODEL,
      models: Array.isArray(data.models) && data.models.length > 0 ? data.models : GOOGLE_AI_FALLBACK_MODELS,
      canRemember: Boolean(data.can_remember),
    })
  }, [])

  const runAction = useCallback(async (action: () => Promise<void>, fallbackMessage: string): Promise<boolean> => {
    if (isSending() || settingsInFlight.current) return false
    settingsInFlight.current = true
    setSettingsBusy(true)
    try {
      await action()
      return true
    } catch (cause) {
      setSettingsTone('error')
      setSettingsMessage(cause instanceof Error ? cause.message : fallbackMessage)
      return false
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }, [isSending])

  const saveApiKey = useCallback(async (apiKey: string): Promise<boolean> => {
    return runAction(async () => {
      setSettingsTone('info')
      setSettingsMessage('Verifying API key and fetching available Gemini models…')
      const data = await saveGoogleApiKey(apiKey, settings.model)
      applySettings(data)
      onConversationReset()
      setSettingsTone('ok')
      setSettingsMessage(data.message || 'API key verified and models loaded.')
      if (data.configured) setSettingsOpen(false)
    }, 'Failed to verify API key.')
  }, [applySettings, onConversationReset, runAction, settings.model])

  const removeCredentials = useCallback(async () => {
    await runAction(async () => {
      const data = await removeGoogleApiKey()
      applySettings(data)
      onConversationReset()
      setSettingsTone('info')
      setSettingsMessage('API key removed.')
    }, 'Failed to remove API key.')
  }, [applySettings, onConversationReset, runAction])

  const changeModel = useCallback(async (model: string) => {
    await runAction(async () => {
      const data = await selectGoogleModel(model)
      applySettings(data)
      setSettingsTone('ok')
      setSettingsMessage('Model updated.')
    }, 'Failed to update model.')
  }, [applySettings, runAction])

  return {
    settings,
    settingsReady,
    setSettingsReady,
    settingsLoadAttempt,
    setSettingsLoadAttempt,
    settingsOpen,
    setSettingsOpen,
    settingsBusy,
    settingsMessage,
    setSettingsMessage,
    settingsTone,
    setSettingsTone,
    settingsInFlight,
    applySettings,
    saveApiKey,
    removeCredentials,
    changeModel,
  }
}
