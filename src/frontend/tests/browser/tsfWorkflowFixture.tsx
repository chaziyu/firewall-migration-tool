import React, { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { TsfExplorer } from '../../src/features/tsf/TsfExplorer'

export function SyntheticTsfApp() {
  const [id, setId] = useState('a')
  const [opened, setOpened] = useState(false)
  return <>
    <button onClick={() => setId(id === 'a' ? 'b' : 'a')}>Reset synthetic session</button>
    {opened ? <><p>Read Config opened</p><button onClick={() => setOpened(false)}>Return to TSF Explorer</button></> :
    <TsfExplorer session={{ sessionId: id, filename: 'synthetic.zip', totalFiles: 1, skippedCount: 0 }}
      onOpenConfiguration={() => setOpened(true)}
      initialStatus={{ success: true, total_files: 1, content_ready: true, content_progress: 1, content_error: '' }}
      initialRootTree={{ success: true, path: '', dirs: [], files: [] }} />}
  </>
}

createRoot(document.getElementById('root')!).render(<SyntheticTsfApp />)
