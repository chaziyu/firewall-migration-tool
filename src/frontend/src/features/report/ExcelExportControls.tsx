import { useId } from 'react'
import { Button } from '../../components/common/Button'

export function ExcelExportControls({ vendor, profile, onProfileChange, exporting, onExport }: {
  vendor: string
  profile: 'fast' | 'full'
  onProfileChange: (value: 'fast' | 'full') => void
  exporting: boolean
  onExport: () => void
}) {
  const descriptionId = useId()
  const evidence = 'FAST omits detailed Source Inventory and Extraction Coverage where available. Collection and derived coverage remain available.'
  const nativeAppendix = vendor === 'palo_alto' ? ' FAST also omits the PAN-OS Source Appendix.' : ''
  return <div className="excel-export-controls">
    <div className="excel-actions">
      <details className="excel-profile-help"><summary>About Excel profiles</summary><p id={descriptionId} className="excel-profile-description">{evidence}{nativeAppendix} FULL retains all available report sheets; it does not imply complete extraction.</p></details>
      <label className="excel-profile-control">Excel profile<select aria-label="Excel export profile" aria-describedby={descriptionId} value={profile} disabled={exporting} onChange={(event) => onProfileChange(event.target.value as 'fast' | 'full')}><option value="fast">FAST</option><option value="full">FULL</option></select></label>
      <Button type="button" variant="primary" className="excel-export-button" disabled={exporting} aria-busy={exporting} onClick={onExport}>{exporting ? 'Preparing workbook…' : 'Export Excel'}</Button>
    </div>
  </div>
}
