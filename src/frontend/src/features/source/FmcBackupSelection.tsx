import { useState } from 'react'
import { Button } from '../../components/common/Button'
import type { FmcBackupCatalog } from './fmcBackupApi'

export function FmcBackupSelection({ catalog, onSelect }: {
  catalog: FmcBackupCatalog
  onSelect: (archiveId: string, revision: string) => void
}) {
  const [device, setDevice] = useState('')
  const [revision, setRevision] = useState('')
  const groups = [...new Set(catalog.revisions.map(item => item.archive_id))]
  const revisions = catalog.revisions.filter(item => item.archive_id === device)
  const selected = revisions.find(item => item.revision === revision)
  return (
    <div>
      <p role="status">{catalog.archive_groups} archive groups · {catalog.revisions.length} revisions. Device identity and deployment state are unverified.</p>
      <div className="ui-form-grid">
        <label className="field">
          <span>Device archive group</span>
          <select value={device} onChange={event => { setDevice(event.target.value); setRevision('') }}>
            <option value="">Select archive group</option>
            {groups.map(group => <option key={group} value={group}>{group}</option>)}
          </select>
        </label>
        <label className="field">
          <span>Revision</span>
          <select value={revision} disabled={!device} onChange={event => setRevision(event.target.value)}>
            <option value="">Select revision</option>
            {revisions.map(item => <option key={item.revision} value={item.revision} disabled={!item.has_deployment}>
              {item.revision}{item.has_deployment ? '' : ' (no deployment database)'}
            </option>)}
          </select>
        </label>
      </div>
      {selected && <p className="fw-landing-desc">{selected.has_manifest_candidate ? 'Archived CLI candidate available.' : 'No verified CLI match; structured deployment only.'}</p>}
      <div className="action-row">
        <Button type="button" disabled={!selected?.has_deployment} onClick={() => onSelect(device, revision)}>Read configuration</Button>
      </div>
      <small>One revision per upload. The local temporary archive is deleted after analysis.</small>
    </div>
  )
}
