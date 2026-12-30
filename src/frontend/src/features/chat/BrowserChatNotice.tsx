import { useEffect, useRef } from 'react'
import { Button } from '../../components/common/Button'
import styles from './ConfigChatWidget.module.css'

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
    <dialog ref={dialogRef} className={`fw-chat-panel ${styles.panel} ${styles.unavailable}`} aria-labelledby="fw-chat-notice-title"
      onCancel={(event) => { event.preventDefault(); onOpenChange(false) }}>
      <header className={styles.header}>
        <h2 id="fw-chat-notice-title" className={styles.title}>CTC Internal AI</h2>
        <Button type="button" variant="outline" size="compact" iconOnly aria-label="Close" onClick={() => onOpenChange(false)}>×</Button>
      </header>
      <div className={styles.messages}>
        <div className={styles.setup}>
          <p>CTC AI is unavailable in Static Web.</p>
          <p>Use the Windows desktop app or run <strong>Local Mode Web.bat</strong> on your laptop. Connect to CTC LAN or VPN, open Ask AI and import your approved provider JSON file.</p>
          <a className="secondary-button" href="https://github.com/chaziyu/firewall-migration-tool/releases/latest" target="_blank" rel="noopener noreferrer">Download Desktop</a>
        </div>
      </div>
    </dialog>
  )
}
