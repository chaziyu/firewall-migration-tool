import { useContext } from 'react'
import { createPortal } from 'react-dom'
import { Button } from '../common/Button'
import { ToolHeaderContext } from './toolHeaderContext'
import styles from './ToolResultHeader.module.css'

export function ToolResultHeader({ filename, description, onEdit, editLabel = 'Edit settings', onBack }: {
  filename: string
  description?: string
  onEdit: () => void
  editLabel?: string
  onBack?: () => void
}) {
  const host = useContext(ToolHeaderContext)
  const content = (
    <div className={`fw-tool-result-header ${styles.header}`}>
      <span className="fw-workspace-file" title={description ? `${filename} · ${description}` : filename}>
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10zM13 3v7h7M8 14h8M8 17h6" />
        </svg>
        <span className="fw-workspace-file-name">{filename}</span>
      </span>
      <Button type="button" variant="secondary" size="compact" onClick={onEdit}>{editLabel}</Button>
      {onBack && <Button type="button" variant="text" size="compact" onClick={onBack}>Back to Read Config</Button>}
    </div>
  )
  return host ? createPortal(content, host) : content
}
