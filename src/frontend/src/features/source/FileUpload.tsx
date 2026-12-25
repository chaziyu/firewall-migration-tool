import { useId, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Button } from '../../components/common/Button'
import { getDesktopApi } from '../../platform/desktop/bridge'
import { openFileWithDesktopApi } from '../../platform/desktop/files'

export function FileUpload({ file, onChange, accept, title = 'Drop your configuration here', helpText, disabled = false, description, children, maxBytes, maxBytesForFile, browserPicker = false, onBrowse, validateFile }: {
  file: File | null
  onChange: (file: File | null) => void
  accept?: string
  title?: string
  helpText?: string
  disabled?: boolean
  description?: string
  children?: ReactNode
  maxBytes?: number
  maxBytesForFile?: (file: File) => number
  browserPicker?: boolean
  onBrowse?: () => Promise<void>
  validateFile?: (file: File) => string | null
}) {
  const input = useRef<HTMLInputElement>(null)
  const inputId = useId()
  const [error, setError] = useState<string | null>(null)

  function selectFile(selected: File | undefined) {
    if (!selected || disabled) return
    const validationError = validateFile?.(selected)
    if (validationError) {
      setError(validationError)
      return
    }
    const limit = maxBytesForFile ? maxBytesForFile(selected) : maxBytes
    if (limit !== undefined && selected.size > limit) {
      setError(`This file exceeds the ${formatFileSize(limit)} upload limit. Choose a smaller file.`)
      if (input.current) input.current.value = ''
      return
    }
    if (selected.size === 0) {
      setError('This file is empty. Choose a file that contains data.')
      if (input.current) input.current.value = ''
      onChange(null)
      return
    }
    setError(null)
    onChange(selected)
  }

  function removeFile() {
    if (input.current) input.current.value = ''
    setError(null)
    onChange(null)
  }

  function handleBrowseClick() {
    if (disabled) return
    if (onBrowse) {
      setError(null)
      void onBrowse().catch((err: unknown) => setError(err instanceof Error ? err.message : 'Could not open file'))
      return
    }
    const api = getDesktopApi()
    if (browserPicker || !api?.open_file) {
      input.current?.click()
      return
    }
    void openFileWithDesktopApi(accept)
      .then((picked) => {
        if (picked) selectFile(picked)
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : 'Could not open file')
      })
  }

  return (
    <div className="file-upload">
      {!file && <button type="button" className="dropzone" disabled={disabled} onClick={handleBrowseClick} onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
        event.preventDefault()
        selectFile(event.dataTransfer.files[0])
      }}>
        <span className="drop-illustration" aria-hidden="true"><span className="document-back" /><span className="document-front"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9Zm0 0v6h6M8 13h8M8 17h5" /></svg><span className="document-line" /><span className="document-line short" /></span><span className="upload-symbol">↑</span></span>
        <strong>{title}</strong>
        <span>or <span className="browse-link">browse files</span> on your computer</span>
        <small>{helpText ?? `Supports configuration files${accept ? ` (${accept.split(',').join(', ')})` : ''}`}</small>
      </button>}
      <input
        ref={input}
        id={inputId}
        type="file"
        aria-label={title}
        // Static Web uses post-selection validation for proprietary extensions:
        // iOS can disable otherwise valid files when the native picker is filtered.
        accept={import.meta.env?.VITE_BROWSER_RUNTIME === '1' && validateFile ? undefined : accept}
        disabled={disabled}
        className="visually-hidden"
        aria-describedby={error ? `${inputId}-error` : undefined}
        onChange={(event) => { selectFile(event.currentTarget.files?.[0]); event.currentTarget.value = '' }}
      />
      {file && (
        <SelectedFileCard name={file.name} description={formatFileSize(file.size) + (description ? ' · ' + description : '')}
          disabled={disabled} onReplace={handleBrowseClick} onRemove={removeFile}>{children}</SelectedFileCard>
      )}
      {error && <small id={`${inputId}-error`} role="alert">{error}</small>}
    </div>
  )
}

export function SelectedFileCard({ name, description, disabled = false, onReplace, onRemove, children }: {
  name: string; description: string; disabled?: boolean; onReplace?: () => void; onRemove: () => void; children?: ReactNode
}) {
  return <div className="selected-file">
    <div className="selected-file-header">
      <span className="selected-file-icon" aria-hidden="true"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9Zm0 0v6h6M8 13h8M8 17h5" /></svg></span>
      <span className="selected-file-details"><strong title={name}>{name}</strong><small>{description}</small></span>
      <div className="selected-file-actions">
        {onReplace && <Button type="button" variant="text" size="compact" disabled={disabled} onClick={onReplace}>Replace</Button>}
        <Button type="button" variant="text" size="compact" disabled={disabled} aria-label="Remove configuration file" onClick={onRemove}>×</Button>
      </div>
    </div>
    {children && <div className="selected-file-status">{children}</div>}
  </div>
}

function formatFileSize(bytes: number) {
  if (bytes < 1024) return `${bytes} Bytes`
  const units = ['KB', 'MB', 'GB', 'TB']
  let size = bytes / 1024
  let unit = 0
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024
    unit += 1
  }
  return `${size.toFixed(1)} ${units[unit]}`
}
