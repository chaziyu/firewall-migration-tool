import { useEffect, useRef } from 'react'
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
  const dismissRef = useRef(onDismiss)
  const dismissedMessageRef = useRef<string | null>(null)
  const timerRef = useRef<number | null>(null)

  useEffect(() => {
    dismissRef.current = onDismiss
  }, [onDismiss])

  const hasDismiss = Boolean(onDismiss)

  useEffect(() => {
    dismissedMessageRef.current = null
    if (!message || !hasDismiss || durationMs <= 0) return

    const activeMessage = message
    const timer = window.setTimeout(() => {
      timerRef.current = null
      if (dismissedMessageRef.current === activeMessage) return
      dismissedMessageRef.current = activeMessage
      dismissRef.current?.()
    }, durationMs)
    timerRef.current = timer

    return () => {
      window.clearTimeout(timer)
      if (timerRef.current === timer) timerRef.current = null
    }
  }, [message, hasDismiss, durationMs])

  if (!message) return null

  const handleDismiss = () => {
    if (dismissedMessageRef.current === message) return
    dismissedMessageRef.current = message
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current)
      timerRef.current = null
    }
    dismissRef.current?.()
  }

  return (
    <div
      className={`${styles.toast} ${styles[tone]}`}
      role="status"
      aria-live="polite"
    >
      <span className={styles.dot} aria-hidden="true" />
      <span className={styles.message}>{message}</span>
      {onDismiss && (
        <button
          type="button"
          className={styles.close}
          onClick={handleDismiss}
          aria-label="Dismiss notification"
        >
          ×
        </button>
      )}
    </div>
  )
}
