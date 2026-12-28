import { useEffect, useRef } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { closeDialogWithTransition } from '../../utils/dialogTransitions'
import { WhereUsedSearchContent } from './WhereUsedPanel'
import { openQuickSearchTarget } from './quickSearchNavigation'

export function QuickSearchModal({
  open,
  onClose,
  vendor,
  sourceEvidence,
}: {
  open: boolean
  onClose: () => void
  vendor: string
  sourceEvidence: SourceEvidence
}) {
  const inputRef = useRef<HTMLInputElement>(null)
  const dialogRef = useRef<HTMLDialogElement>(null)
  const onCloseRef = useRef(onClose)
  const returnFocusRef = useRef<HTMLElement | null>(null)
  const openRef = useRef(false)

  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    if (open && !openRef.current) {
      returnFocusRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null
      openRef.current = true
      dialog.removeAttribute('data-closing')
      if (!dialog.open) dialog.showModal()
      inputRef.current?.focus()
    }
    if (!open && openRef.current) {
      openRef.current = false
      void closeDialogWithTransition(dialog).then(() => {
        if (openRef.current) return
        const trigger = returnFocusRef.current
        returnFocusRef.current = null
        if (trigger?.isConnected) trigger.focus()
      })
    }
  }, [open])

  useEffect(() => () => {
    const dialog = dialogRef.current
    if (dialog?.open) dialog.close()
    openRef.current = false
    const trigger = returnFocusRef.current
    returnFocusRef.current = null
    if (trigger?.isConnected) trigger.focus()
  }, [])

  return (
    <dialog
      ref={dialogRef}
      className="fw-qs-dialog fw-dialog-transition"
      aria-label="Global Quick Search"
      onCancel={(event) => {
        event.preventDefault()
        if (openRef.current) onCloseRef.current()
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget && openRef.current) onCloseRef.current()
      }}
    >
        <div className="fw-qs-header">
          <div className="fw-qs-title">
            <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <circle cx="11" cy="11" r="7" />
              <path d="m20 20-3.5-3.5" />
            </svg>
            <span>Global Quick Search</span>
            <span className="fw-qs-subtitle">IP, CIDR, or Object Name</span>
          </div>
          <button
            type="button"
            className="fw-qs-close-btn"
            onClick={onClose}
            aria-label="Close quick search"
            title="Close (Esc)"
          >
            <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M18 6 6 18M6 6l12 12" />
            </svg>
          </button>
        </div>
        <div className="fw-qs-body">
          <WhereUsedSearchContent
            vendor={vendor}
            sourceEvidence={sourceEvidence}
            inputRef={inputRef}
            compact
            onNavigate={vendor === 'cisco_ftd' ? target => {
              openQuickSearchTarget(sourceEvidence, target)
              onClose()
            } : undefined}
          />
        </div>
    </dialog>
  )
}
import './QuickSearchModal.css'
