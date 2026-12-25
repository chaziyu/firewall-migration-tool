import { Button } from '../../components/common/Button'
import type { TsfScanProgress } from './types'

export function TsfScanControls({ progress, bytes, loading, cancelled, continuation, onCancel, onContinue }: {
  progress?: TsfScanProgress
  bytes: number
  loading: boolean
  cancelled: boolean
  continuation?: string | null
  onCancel: () => void
  onContinue: () => void
}) {
  return <div className="tsf-pager">
    {(loading || progress || cancelled) && <span role="status">
      {loading ? 'Scanning' : cancelled ? 'Scan cancelled' : 'Batch complete'}
      {progress && <> · {progress.remaining} of {progress.sources} sources remaining</>}
      {bytes > 0 && <> · {(bytes / 1024 / 1024).toFixed(1)} MiB read</>}
    </span>}
    {loading && <Button size="compact" type="button" variant="secondary" onClick={onCancel}>Cancel</Button>}
    {!loading && continuation && <Button size="compact" type="button" onClick={onContinue}>Continue scan</Button>}
  </div>
}

export function TsfScanSource({ value, onChange, paths, disabled }: {
  value: string; onChange: (value: string) => void; paths: string[]; disabled: boolean
}) {
  return <label className="tsf-field"><span>Source file</span>
    <select className="ui-compact-select" value={value} disabled={disabled} onChange={event => onChange(event.target.value)}>
      <option value="">All selected sources</option>
      {paths.map(path => <option key={path} value={path}>{path}</option>)}
    </select>
  </label>
}
