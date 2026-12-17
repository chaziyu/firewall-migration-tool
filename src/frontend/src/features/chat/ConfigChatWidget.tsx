import { useEffect, useRef, useState } from 'react'
import type { SourcePreviewData } from '../source/types'
import { renderMarkdownBlocks } from './markdown'

export interface ChatMessage {
  role: 'user' | 'assistant'
  content: string
  error?: boolean
}

export interface KeyStatus {
  configured: boolean
  source: string | null
  masked: string | null
  remembered?: boolean
}

type Provider = 'gemini' | 'ctc'
type Settings = {
  provider?: Provider
  ctc_available?: boolean
  ctc_import_allowed?: boolean
  ctc_imported?: boolean
  ctc_insecure_http?: boolean
  can_remember?: boolean
  key_status?: KeyStatus
  providers?: Record<Provider, KeyStatus>
  ok?: boolean
  error?: string
  message?: string
}

type ChatSize = 'compact' | 'expanded' | 'overlay'

function chatFetch(path: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers)
  try {
    const token = sessionStorage.getItem('fw-local-ai')
    if (token && /^[A-Za-z0-9_-]{43}$/.test(token)) headers.set('X-FWMigrate-Local-AI', token)
  } catch {
    // Desktop uses its existing native authentication instead.
  }
  return fetch(path, { ...init, headers })
}

const SUGGESTED_QUESTIONS = [
  'Summarize interfaces, zones, and routing setup',
  'Highlight top validation errors and unresolved references',
  'Which policies permit wide/any traffic or lack inspection profiles?',
]

export function ConfigChatWidget({
  vendor,
  filename,
  preview,
  open,
  onOpenChange,
  hideFloatingTrigger = false,
}: {
  vendor: string
  filename: string
  preview: SourcePreviewData
  open?: boolean
  onOpenChange?: (open: boolean) => void
  hideFloatingTrigger?: boolean
}) {
  const [internalOpen, setInternalOpen] = useState(false)
  const isOpen = open ?? internalOpen
  const setIsOpen = (next: boolean | ((prev: boolean) => boolean)) => {
    const resolved = typeof next === 'function' ? next(isOpen) : next
    if (onOpenChange) onOpenChange(resolved)
    else setInternalOpen(resolved)
  }
  const [size, setSize] = useState<ChatSize>('compact')
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [question, setQuestion] = useState('')
  const [sending, setSending] = useState(false)
  const [vendorMismatch, setVendorMismatch] = useState<string | null>(null)
  const [keyStatus, setKeyStatus] = useState<KeyStatus>({ configured: false, source: null, masked: null })
  const [keyDrawerOpen, setKeyDrawerOpen] = useState(false)
  const [keyInput, setKeyInput] = useState('')
  const [provider, setProvider] = useState<Provider>('gemini')
  const [ctcAvailable, setCtcAvailable] = useState(false)
  const [ctcImportAllowed, setCtcImportAllowed] = useState(false)
  const [ctcImported, setCtcImported] = useState(false)
  const [ctcInsecureHttp, setCtcInsecureHttp] = useState(false)
  const [canRemember, setCanRemember] = useState(false)
  const [remember, setRemember] = useState(false)
  const [settingsBusy, setSettingsBusy] = useState(false)
  const [settingsReady, setSettingsReady] = useState(false)
  const [settingsLoadAttempt, setSettingsLoadAttempt] = useState(0)
  const [settingsMessage, setSettingsMessage] = useState('')
  const settingsInFlight = useRef(false)
  const sourceIdentity = preview.source_digest ?? preview.source_evidence?.source_text ?? ''
  const activeSource = useRef({ vendor, filename, sourceIdentity })
  const providerLabel = provider === 'ctc' ? 'CTC Internal AI' : 'Google Gemini'

  function applySettings(data: Settings) {
    if (data.provider) setProvider(data.provider)
    if (data.ctc_available !== undefined) setCtcAvailable(data.ctc_available)
    if (data.ctc_import_allowed !== undefined) setCtcImportAllowed(data.ctc_import_allowed)
    if (data.ctc_imported !== undefined) setCtcImported(data.ctc_imported)
    if (data.ctc_insecure_http !== undefined) setCtcInsecureHttp(data.ctc_insecure_http)
    if (data.can_remember !== undefined) setCanRemember(data.can_remember)
    if (data.key_status) {
      setKeyStatus(data.key_status)
      setRemember(data.key_status.remembered || (!data.key_status.configured && data.can_remember === true))
    }
  }
  const messagesEndRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    if (!isOpen) return
    let active = true
    setSettingsReady(false)
    chatFetch('/api/chat')
      .then(async (res) => {
        if (!res.ok) {
          const error = await res.json().catch(() => ({})) as Settings
          throw new Error(error.error || 'Could not load AI settings.')
        }
        const data = (await res.json()) as {
          history?: ChatMessage[]
          vendor_mismatch?: string | null
        } & Settings
        if (!active) return
        applySettings(data)
        setSettingsReady(true)
        if (!data.key_status?.configured) setKeyDrawerOpen(true)
      })
      .catch((error: unknown) => {
        if (active) {
          setSettingsMessage(error instanceof Error ? error.message : 'Could not load AI settings. Retry.')
          setKeyDrawerOpen(true)
        }
      })
    return () => { active = false }
  }, [isOpen, settingsLoadAttempt])

  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ block: 'end' })
  }, [messages, sending, isOpen])

  useEffect(() => {
    if (isOpen) inputRef.current?.focus()
  }, [isOpen])

  useEffect(() => {
    activeSource.current = { vendor, filename, sourceIdentity }
    setMessages([])
    setVendorMismatch(null)
  }, [vendor, filename, sourceIdentity])

  async function saveApiKey(value: string | undefined, nextProvider: Provider = provider) {
    if (!settingsReady || settingsInFlight.current || sending) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    setSettingsMessage('')
    try {
      const res = await chatFetch('/api/chat/settings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider: nextProvider, api_key: value, remember: value ? remember : false }),
      })
      const data = (await res.json()) as Settings
      if (!res.ok || data.ok === false) {
        setSettingsMessage(data.error || 'Could not save AI settings.')
        return
      }
      applySettings(data)
      setKeyInput('')
      setMessages([])
      setVendorMismatch(null)
      setSettingsMessage(value === '' ? 'Saved credential removed.' : 'Settings saved.')
      if (value) setKeyDrawerOpen(false)
    } catch {
      setSettingsMessage('Could not save AI settings.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  function selectProvider(next: Provider) {
    setKeyInput('')
    setSettingsMessage('')
    if (next === 'ctc' && !ctcAvailable && ctcImportAllowed) {
      // Show setup before a server-side provider can be selected.
      setProvider('ctc')
      setKeyStatus({ configured: false, source: null, masked: null })
      return
    }
    void saveApiKey(undefined, next)
  }

  async function importProvider(file: File) {
    if (!ctcImportAllowed || settingsInFlight.current || sending || !settingsReady) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    setSettingsMessage('')
    try {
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
      if (!window.confirm('Import or replace CTC provider settings for this Windows account?\nEndpoint: ' +
          profile.base_url + '\nModel: ' + profile.model + warning +
          '\nOnly import a file supplied by your department.')) return
      const res = await chatFetch('/api/chat/provisioning', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const data = (await res.json()) as Settings
      if (!res.ok || !data.ok) {
        setSettingsMessage(data.error || 'Provider import failed.')
        return
      }
      applySettings(data)
      setKeyInput('')
      setMessages([])
      setVendorMismatch(null)
      setSettingsMessage('Provider imported and protected on this device. Test connection before sending data.')
    } catch {
      // Never echo file contents or parsing exceptions: the document contains a token.
      setSettingsMessage('Provider import failed. Check the approved JSON file.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  async function removeProvider() {
    if (!ctcImported || settingsInFlight.current || sending || !settingsReady ||
        !window.confirm('Remove the imported CTC settings and saved token from this Windows account?')) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    try {
      const res = await chatFetch('/api/chat/provisioning', { method: 'DELETE' })
      const data = (await res.json()) as Settings
      if (!res.ok || !data.ok) {
        setSettingsMessage(data.error || 'Could not remove provider.')
        return
      }
      applySettings(data)
      setKeyInput('')
      setMessages([])
      setVendorMismatch(null)
      setSettingsMessage('Imported provider and credential removed.')
    } catch {
      setSettingsMessage('Could not remove provider.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  async function testConnection() {
    if (settingsInFlight.current || sending) return
    settingsInFlight.current = true
    setSettingsBusy(true)
    setSettingsMessage('')
    try {
      const res = await chatFetch('/api/chat/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ provider, api_key: keyInput.trim() || undefined }),
      })
      const data = (await res.json()) as Settings
      setSettingsMessage(res.ok && data.ok ? 'Connection verified.' : data.error || 'Connection failed.')
    } catch {
      setSettingsMessage('Connection failed.')
    } finally {
      settingsInFlight.current = false
      setSettingsBusy(false)
    }
  }

  async function clearConversation() {
    try {
      await chatFetch('/api/chat', { method: 'DELETE' })
    } catch {
      // Clear local state regardless.
    }
    setMessages([])
  }

  async function sendQuestion(rawQuestion: string) {
    const trimmed = rawQuestion.trim()
    if (!trimmed || sending || settingsInFlight.current || !settingsReady) return
    if (!keyStatus.configured || (provider === 'ctc' && !ctcAvailable)) {
      setKeyDrawerOpen(true)
      return
    }
    setQuestion('')
    setSending(true)
    setMessages((prev) => [...prev, { role: 'user', content: trimmed }])

    try {
      const res = await chatFetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          question: trimmed,
          provider,
          vendor: vendor || preview.vendor || 'firewall',
          filename: filename || preview.source_evidence?.source_name || 'config',
          source_text: preview.source_evidence?.source_text,
          preview,
        }),
      })
      const data = (await res.json()) as {
        ok?: boolean
        reply?: string
        error?: string
        history?: ChatMessage[]
        vendor_mismatch?: string | null
        key_status?: KeyStatus
      }
      if (activeSource.current.vendor !== vendor || activeSource.current.filename !== filename || activeSource.current.sourceIdentity !== sourceIdentity) return
      // Never silently switch to a different provider after an expired session.
      if (res.ok) applySettings(data)
      if (res.status === 409) {
        setKeyDrawerOpen(true)
        setSettingsMessage(data.error || 'AI session expired. Select your provider and save again.')
      }
      if (data.vendor_mismatch !== undefined) setVendorMismatch(data.vendor_mismatch ?? null)

      if (!res.ok) {
        setMessages((prev) => [...prev, { role: 'assistant', content: `⚠️ ${data.error || 'Chat request failed.'}`, error: true }])
      } else if (data.ok === false) {
        setMessages((prev) => [...prev, { role: 'assistant', content: data.reply || '⚠️ Chat request failed.', error: true }])
        if (!keyStatus.configured) setKeyDrawerOpen(true)
      } else if (Array.isArray(data.history)) {
        setMessages(data.history)
      } else if (data.reply) {
        setMessages((prev) => [...prev, { role: 'assistant', content: data.reply! }])
      }
    } catch (err) {
      if (activeSource.current.vendor !== vendor || activeSource.current.filename !== filename || activeSource.current.sourceIdentity !== sourceIdentity) return
      setMessages((prev) => [
        ...prev,
        { role: 'assistant', content: `⚠️ Network error: ${err instanceof Error ? err.message : 'Request failed'}`, error: true },
      ])
    } finally {
      setSending(false)
      inputRef.current?.focus()
    }
  }

  return (
    <>
      {isOpen && size === 'overlay' && (
        <div className="fw-chat-backdrop" onClick={() => setIsOpen(false)} aria-hidden="true" />
      )}
      {!hideFloatingTrigger && (
        <button
          type="button"
          id="fw-chat-fab"
          className="fw-chat-fab"
          aria-expanded={isOpen}
          aria-label="Ask AI about this firewall config"
          title="Ask AI about this firewall config"
          onClick={() => setIsOpen((current) => !current)}
        >
          <svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z" />
          </svg>
        </button>
      )}
      {isOpen && (
        <section
          id="fw-chat-panel"
          className={`fw-chat-panel size-${size}`}
          aria-label="AI Config Assistant"
        >
          <header className="fw-chat-header">
            <div>
              <div className="fw-chat-header-title">✨ Config Assistant</div>
              <div className="fw-chat-header-sub">
                {vendor || 'firewall'} · {filename || 'Loaded config'}
              </div>
            </div>
            <div className="fw-chat-controls">
              <button
                type="button"
                id="fw-chat-key-toggle"
                className={`fw-chat-icon-btn${keyStatus.configured ? ' has-key' : ''}${keyDrawerOpen ? ' active' : ''}`}
                title={keyStatus.configured ? `${providerLabel} credential configured` : 'Configure AI provider'}
                onClick={() => setKeyDrawerOpen((open) => !open)}
              >
                🔑
              </button>
              {([['compact', '◳', 'Compact'], ['expanded', '◰', 'Expanded'], ['overlay', '⛶', 'Overlay']] as const).map(
                ([sz, icon, label]) => (
                  <button
                    key={sz}
                    type="button"
                    className={`fw-chat-icon-btn${size === sz ? ' active' : ''}`}
                    title={label}
                    aria-label={label}
                    onClick={() => setSize(sz)}
                  >
                    {icon}
                  </button>
                ),
              )}
              <button
                type="button"
                id="fw-chat-clear"
                className="fw-chat-icon-btn"
                title="Clear conversation"
                aria-label="Clear conversation"
                disabled={sending || settingsBusy}
                onClick={() => void clearConversation()}
              >
                🗑
              </button>
              <button
                type="button"
                id="fw-chat-close"
                className="fw-chat-icon-btn"
                title="Close"
                aria-label="Close chat assistant"
                onClick={() => setIsOpen(false)}
              >
                ✕
              </button>
            </div>
          </header>

          {keyDrawerOpen && (
            <div id="fw-chat-key-drawer" className="fw-chat-key-drawer">
              <label className="fw-chat-key-label" htmlFor="fw-chat-provider">AI provider</label>
              <select
                id="fw-chat-provider"
                className="fw-chat-input"
                value={provider}
                disabled={sending || settingsBusy || !settingsReady}
                onChange={(e) => selectProvider(e.target.value as Provider)}
              >
                <option value="gemini">Google Gemini</option>
                <option value="ctc" disabled={!ctcAvailable && !ctcImportAllowed}>CTC Internal AI{ctcAvailable ? '' : ctcImportAllowed ? ' (Setup required)' : ' (Unavailable)'}</option>
              </select>
              {provider === 'ctc' && ctcImportAllowed && (
                <>
                  {!ctcAvailable && <div className="fw-chat-key-hint">Import the JSON provided by your department to configure CTC AI.</div>}
                  <div className="fw-chat-key-row">
                    <label className="fw-chat-key-label" htmlFor="fw-chat-provider-file">{ctcAvailable ? 'Replace provider JSON' : 'Import provider JSON'}</label>
                    {ctcImported && <button type="button" className="fw-chat-btn-secondary" disabled={sending || settingsBusy || !settingsReady}
                      onClick={() => void removeProvider()}>Remove provider</button>}
                  </div>
                  <input id="fw-chat-provider-file" type="file" accept=".json,application/json" className="fw-chat-input"
                    disabled={sending || settingsBusy || !settingsReady}
                    onChange={(e) => {
                      const file = e.currentTarget.files?.[0]
                      e.currentTarget.value = ''
                      if (file) void importProvider(file)
                    }} />
                </>
              )}
              {provider === 'ctc' && ctcInsecureHttp && (
                <div className="fw-chat-key-hint" role="alert">
                  HTTP compatibility enabled. The token and prompts travel without encryption. Use only approved test data on the trusted network.
                </div>
              )}
              <div className="fw-chat-key-row">
                <span className="fw-chat-key-label">
                  {provider === 'ctc' ? 'CTC API token' : 'Gemini API key'}
                </span>
                <span className={`fw-chat-key-badge${keyStatus.configured ? ' is-configured' : ''}`}>
                  {keyStatus.configured ? `Active (${keyStatus.masked})` : 'Not configured'}
                </span>
              </div>
              <div className="fw-chat-key-form">
                <input
                  type="password"
                  id="fw-chat-key-input"
                  className="fw-chat-input"
                  placeholder={provider === 'ctc' ? 'Enter authorized API token' : 'Paste GEMINI_API_KEY (AIza...)'}
                  aria-label={provider === 'ctc' ? 'CTC API token' : 'Gemini API key'}
                  disabled={sending || settingsBusy || !settingsReady || (provider === 'ctc' && !ctcAvailable)}
                  autoComplete="off"
                  value={keyInput}
                  onChange={(e) => setKeyInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' && !e.nativeEvent.isComposing && e.nativeEvent.keyCode !== 229 && keyInput.trim()) {
                      e.preventDefault()
                      void saveApiKey(keyInput.trim())
                    }
                  }}
                />
                <button
                  type="button"
                  className="fw-chat-btn-primary"
                  disabled={sending || settingsBusy || !settingsReady || !keyInput.trim() || (provider === 'ctc' && !ctcAvailable)}
                  onClick={() => { if (keyInput.trim()) void saveApiKey(keyInput.trim()) }}
                >
                  Save
                </button>
                <button
                  type="button"
                  className="fw-chat-btn-secondary"
                  title="Remove saved and session credential"
                  disabled={sending || settingsBusy || !settingsReady || (provider === 'ctc' && !ctcAvailable)}
                  onClick={() => void saveApiKey('')}
                >
                  Clear
                </button>
              </div>
              {canRemember && (
                <label className="fw-chat-key-hint">
                  <input type="checkbox" checked={remember} disabled={sending || settingsBusy}
                    onChange={(e) => setRemember(e.target.checked)} /> Remember on this device
                </label>
              )}
              <div className="fw-chat-key-row">
                <span className="fw-chat-key-hint">
                  {canRemember && remember ? 'Windows DPAPI protection' : 'Current session only'}
                </span>
                <button type="button" className="fw-chat-btn-secondary"
                  disabled={sending || settingsBusy || !settingsReady || (!keyInput.trim() && !keyStatus.configured) || (provider === 'ctc' && !ctcAvailable)}
                  onClick={() => void testConnection()}>Test connection</button>
              </div>
              {!settingsReady && (
                <button type="button" className="fw-chat-btn-secondary"
                  onClick={() => { setSettingsMessage(''); setSettingsLoadAttempt((attempt) => attempt + 1) }}>
                  Retry loading settings
                </button>
              )}
              {settingsMessage && <div className="fw-chat-key-hint" role="status">{settingsMessage}</div>}
            </div>
          )}

          {vendorMismatch && (
            <div className="fw-chat-mismatch">{vendorMismatch}</div>
          )}

          <div className="fw-chat-privacy-notice" role="note">
            {provider === 'ctc' && ctcInsecureHttp
              ? 'CTC HTTP test mode: token and configuration summary are unencrypted in transit. Use only approved non-sensitive test data.'
              : <>Queries send a structured configuration summary to {providerLabel}. Review data-sharing policy before sending.</>}
          </div>

          <div className="fw-chat-messages">
            {messages.length === 0 && !sending ? (
              <div className="fw-chat-empty">
                <p>Ask anything about policies, routes, VPNs, interfaces, security profiles, or validation findings in this config.</p>
                <div className="fw-chat-suggestions">
                  {SUGGESTED_QUESTIONS.map((suggestion) => (
                    <button
                      key={suggestion}
                      type="button"
                      className="fw-chat-suggestion-chip"
                      disabled={sending || settingsBusy || !settingsReady}
                  onClick={() => void sendQuestion(suggestion)}
                    >
                      {suggestion}
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((msg, idx) => (
                <div
                  key={idx}
                  className={`fw-chat-msg fw-chat-msg-${msg.role === 'user' ? 'user' : 'assistant'}${msg.error ? ' fw-chat-msg-error' : ''}`}
                >
                  {msg.role === 'user' ? msg.content : renderMarkdownBlocks(msg.content)}
                </div>
              ))
            )}
            {sending && (
              <div className="fw-chat-msg fw-chat-msg-assistant">
                Thinking…
              </div>
            )}
            <div ref={messagesEndRef} />
          </div>

          <form
            className="fw-chat-input-bar"
            onSubmit={(e) => {
              e.preventDefault()
              void sendQuestion(question)
            }}
          >
            <input
              ref={inputRef}
              type="text"
              className="fw-chat-input"
              placeholder="Ask about this config..."
              autoComplete="off"
              disabled={sending || settingsBusy || !settingsReady}
              value={question}
              onChange={(e) => setQuestion(e.target.value)}
            />
            <button type="submit" className="fw-chat-btn-primary" disabled={sending || settingsBusy || !settingsReady || !question.trim()}>
              Send
            </button>
          </form>
        </section>
      )}
    </>
  )
}
import './ConfigChatWidget.css'
