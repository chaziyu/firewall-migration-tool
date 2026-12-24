import { useEffect, useRef, useState } from 'react'
import styles from './Toast.module.css'

export function Toast({
  message,
  onDismiss,
  durationMs = 5000,
  tone = 'success',
}: {
  message: string
  onDismiss?: () => void
  durationMs?: number
  tone?: 'success' | 'info' | 'danger'
}) {
  const [closingMessage, setClosingMessage] = useState<string | null>(null)
  const closing = closingMessage === message
  const toastRef = useRef<HTMLDivElement>(null)
  const dismissRef = useRef(onDismiss)
  useEffect(() => { dismissRef.current = onDismiss }, [onDismiss])

  useEffect(() => {
    if (!message || !onDismiss || durationMs <= 0 || closing) return
    const timer = window.setTimeout(() => setClosingMessage(message), durationMs)
    return () => window.clearTimeout(timer)
  }, [message, onDismiss, durationMs, closing])

  useEffect(() => {
    if (!closing || !message) return
    const duration = toastRef.current ? window.getComputedStyle(toastRef.current).animationDuration : '0s'
    const ms = Number.parseFloat(duration) * (duration.endsWith('ms') ? 1 : 1000)
    const timer = window.setTimeout(() => {
      setClosingMessage(null)
      dismissRef.current?.()
    }, Number.isFinite(ms) ? ms : 0)
    return () => window.clearTimeout(timer)
  }, [closing, message])

  if (!message) return null

  return (
    <div
      ref={toastRef}
      className={`${styles.toast} ${styles[tone]}${closing ? ` ${styles.closing}` : ''}`}
      role="status"
      aria-live="polite"
    >
      <span className={styles.dot} aria-hidden="true" />
      <span className={styles.message}>{message}</span>
      {onDismiss && (
        <button
          type="button"
          className={styles.close}
          disabled={closing}
          onClick={() => setClosingMessage(message)}
          aria-label="Dismiss notification"
        >
          ×
        </button>
      )}
    </div>
  )
}
