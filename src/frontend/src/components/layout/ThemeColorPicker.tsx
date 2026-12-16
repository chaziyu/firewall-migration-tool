import { useEffect, useId, useRef, useState, type PointerEvent } from 'react'
import { buildColorTheme, CUSTOM_COLOR_PROPERTIES, DEFAULT_COLOR, hexToHsv, hsvToHex, normalizeHex, type HsvColor, type ThemeMode } from '../../styles/themeColor'
import { resetPreference, updatePreferences } from '../../storage/preferencesStore'
import { useUserPreferences } from '../../storage/useUserPreferences'

const presets = [
  { name: 'Blue', color: null },
  { name: 'Ocean', color: '#367fa0' },
  { name: 'Lavender', color: '#8871b5' },
  { name: 'Rose', color: '#b66b83' },
  { name: 'Amber', color: '#be9038' },
  { name: 'Slate', color: '#667585' },
]

export function ThemeColorPicker({ theme }: { theme: ThemeMode }) {
  const dialog = useRef<HTMLDialogElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const id = useId()
  const [open, setOpen] = useState(false)
  const userPreferences = useUserPreferences()
  const [color, setColor] = useState<HsvColor | null>(() => {
    const saved = normalizeHex(userPreferences.theme_color)
    return saved ? hexToHsv(saved) : null
  })
  const [hexDraft, setHexDraft] = useState<string | null>(null)
  const selected = color ?? hexToHsv(DEFAULT_COLOR)
  const hex = hsvToHex(selected)
  const customHex = color === null ? null : hex
  const invalidHex = hexDraft !== null && normalizeHex(hexDraft) === null
  const angle = (selected.hue - 90) * Math.PI / 180

  useEffect(() => {
    const root = document.documentElement
    const properties = customHex ? buildColorTheme(customHex, theme) : null
    for (const property of CUSTOM_COLOR_PROPERTIES) {
      if (properties) root.style.setProperty(property, properties[property])
      else root.style.removeProperty(property)
    }
    if (customHex && customHex !== userPreferences.theme_color) void updatePreferences({ theme_color: customHex })
    else if (!customHex && userPreferences.theme_color) void resetPreference('theme_color')
  }, [customHex, theme, userPreferences.theme_color])

  function openPicker() {
    const element = dialog.current
    if (!element || element.open) return
    element.showModal()
    setOpen(true)
  }

  function closePicker() {
    if (dialog.current?.open) dialog.current.close()
  }

  function onClosed() {
    setOpen(false)
    setHexDraft(null)
    if (trigger.current?.isConnected) trigger.current.focus()
  }

  function choose(next: HsvColor | null) {
    setHexDraft(null)
    setColor(next)
  }

  function chooseFromWheel(event: PointerEvent<HTMLDivElement>) {
    const rect = event.currentTarget.getBoundingClientRect()
    const x = event.clientX - rect.left - rect.width / 2
    const y = event.clientY - rect.top - rect.height / 2
    choose({
      ...selected,
      hue: (Math.atan2(y, x) * 180 / Math.PI + 450) % 360,
      saturation: Math.min(1, Math.hypot(x, y) / (rect.width / 2)),
    })
  }

  return <div className="theme-picker">
    <button ref={trigger} type="button" className="secondary-button color-picker-toggle" aria-haspopup="dialog" aria-expanded={open} aria-controls={`${id}-dialog`} onClick={openPicker}><span className="color-picker-swatch" style={{ background: hex }} aria-hidden="true" />Colors</button>
    <dialog ref={dialog} id={`${id}-dialog`} className="color-picker-panel" aria-labelledby={`${id}-title`} aria-describedby={`${id}-description`} onClose={onClosed} onCancel={event => { event.preventDefault(); closePicker() }} onClick={event => { if (event.target !== event.currentTarget) return; const rect = event.currentTarget.getBoundingClientRect(); if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) closePicker() }}>
      <div className="color-picker-heading"><h2 id={`${id}-title`}>Workspace color</h2><button type="button" className="text-button" onClick={closePicker} aria-label="Close color picker">×</button></div>
      <p className="color-picker-description" id={`${id}-description`}>{theme === 'dark' ? 'Choose an accent color. Dark surfaces stay neutral.' : 'Pick a color to make the workspace yours.'} Your choice saves automatically.</p>
      <div className="color-wheel" role="slider" tabIndex={0} aria-label="Color wheel hue" aria-valuemin={0} aria-valuemax={359} aria-valuenow={Math.round(selected.hue) % 360} aria-valuetext={`${Math.round(selected.hue) % 360} degrees`} aria-describedby={`${id}-wheel-help`}
        onPointerDown={(event) => { event.currentTarget.focus(); event.currentTarget.setPointerCapture(event.pointerId); chooseFromWheel(event) }}
        onPointerMove={(event) => { if (event.currentTarget.hasPointerCapture(event.pointerId)) chooseFromWheel(event) }}
        onKeyDown={(event) => {
          const step = event.shiftKey ? 10 : 1
          const changes: Record<string, number> = { ArrowRight: step, ArrowUp: step, ArrowLeft: -step, ArrowDown: -step }
          if (event.key in changes || event.key === 'Home' || event.key === 'End') {
            event.preventDefault()
            choose({ ...selected, hue: event.key === 'Home' ? 0 : event.key === 'End' ? 359 : (selected.hue + changes[event.key] + 360) % 360 })
          }
        }}>
        <span className="color-wheel-shade" style={{ opacity: 1 - selected.value }} />
        <span className="color-wheel-thumb" style={{ left: `${50 + Math.cos(angle) * selected.saturation * 50}%`, top: `${50 + Math.sin(angle) * selected.saturation * 50}%`, background: hex }} />
      </div>
      <span id={`${id}-wheel-help`} className="visually-hidden">Drag to choose hue and saturation. Use arrow keys to change hue, or Shift and an arrow for larger steps. Adjust saturation and brightness below.</span>
      <label className="color-range-label"><span>Saturation <span className="color-range-value" aria-hidden="true">{Math.round(selected.saturation * 100)}%</span></span><input type="range" min="0" max="100" value={Math.round(selected.saturation * 100)} onChange={(event) => choose({ ...selected, saturation: Number(event.target.value) / 100 })} /></label>
      <label className="color-range-label"><span>Brightness <span className="color-range-value" aria-hidden="true">{Math.round(selected.value * 100)}%</span></span><input type="range" min="0" max="100" value={Math.round(selected.value * 100)} onChange={(event) => choose({ ...selected, value: Number(event.target.value) / 100 })} /></label>
      <label className="color-hex-label">Hex color<input type="text" value={hexDraft ?? hex.toUpperCase()} maxLength={7} spellCheck={false} autoComplete="off" aria-invalid={invalidHex} aria-describedby={invalidHex ? `${id}-hex-error` : undefined} onChange={(event) => {
        const value = event.target.value
        setHexDraft(value)
        const valid = normalizeHex(value)
        if (valid) setColor(hexToHsv(valid))
      }} /></label>
      {invalidHex && <p className="color-hex-error" id={`${id}-hex-error`}>Enter six hex digits, for example #2563eb.</p>}
      <div className="color-presets" role="group" aria-label="Color presets">{presets.map((preset) => <button key={preset.name} type="button" className="color-preset" aria-label={`${preset.name} color`} aria-pressed={customHex === preset.color} title={preset.name} onClick={() => choose(preset.color ? hexToHsv(preset.color) : null)}><span style={{ background: preset.color ?? DEFAULT_COLOR }} aria-hidden="true" /></button>)}</div>
      <div className="color-picker-actions"><button className="secondary-button color-reset" type="button" disabled={color === null && hexDraft === null} onClick={() => choose(null)}>Reset palette</button><button className="primary-button" type="button" onClick={closePicker}>Done</button></div>
    </dialog>
  </div>
}
