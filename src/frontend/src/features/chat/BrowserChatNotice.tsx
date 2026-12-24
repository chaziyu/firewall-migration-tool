import { useEffect, useRef } from 'react'
import './ConfigChatWidget.css'

export default function BrowserChatNotice({ open, onOpenChange }: {
  open: boolean
  onOpenChange: (open: boolean) => void
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    if (!open) return
    const dialog = dialogRef.current
    if (!dialog) return
    const trigger = document.activeElement instanceof HTMLElement ? document.activeElement : null
    if (!dialog.open) dialog.showModal()
    return () => {
      if (dialog.open) dialog.close()
      if (trigger?.isConnected) trigger.focus()
    }
  }, [open])

  if (!open) return null
  return (
    <dialog ref={dialogRef} className="fw-chat-panel fw-chat-unavailable" aria-labelledby="fw-chat-notice-title"
      onCancel={(event) => { event.preventDefault(); onOpenChange(false) }}>
      <header className="fw-chat-header">
        <h2 id="fw-chat-notice-title" className="fw-chat-header-title">CTC Internal AI</h2>
        <button type="button" className="fw-chat-icon-btn" aria-label="Close" onClick={() => onOpenChange(false)}>×</button>
      </header>
      <div className="fw-chat-messages">
        <div className="fw-chat-setup">
          <p>CTC AI is unavailable on GitHub Pages.</p>
          <p>Use the Windows desktop app or run <strong>Local Mode Web.bat</strong> on your laptop. Connect to CTC LAN or VPN, open Ask AI and import your approved provider JSON file.</p>
          <a href="https://github.com/chaziyu/firewall-migration-tool/releases/latest" target="_blank" rel="noopener noreferrer">Download Desktop</a>
        </div>
      </div>
    </dialog>
  )
}
