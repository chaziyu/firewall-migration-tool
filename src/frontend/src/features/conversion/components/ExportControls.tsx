import { Button } from '../../../components/common/Button'
import type { ConversionOutputSummary } from '../types'
import styles from '../ConversionWorkspace.module.css'

interface Props {
  output: ConversionOutputSummary
  exporting: string | null
  onExport: (format: 'commands' | 'bundle' | 'report') => void
}

export function ExportControls({ output, exporting, onExport }: Props) {
  return (
    <div className={styles.exportBar}>
      <span className={styles.muted}>
        {output.command_count} command(s) ready · {output.filename}
        {output.is_partial ? ' (partial)' : ''}
      </span>
      <div className={styles.exportActions}>
        <Button
          type="button"
          variant="primary"
          disabled={!output.export_available || exporting !== null}
          onClick={() => onExport('commands')}
        >
          {exporting === 'commands' ? 'Exporting…' : 'Export Config'}
        </Button>
        <Button
          type="button"
          variant="secondary"
          disabled={!output.export_available || exporting !== null}
          onClick={() => onExport('bundle')}
        >
          {exporting === 'bundle' ? 'Exporting…' : 'Export Bundle (.zip)'}
        </Button>
        <Button
          type="button"
          variant="secondary"
          disabled={exporting !== null}
          onClick={() => onExport('report')}
        >
          {exporting === 'report' ? 'Exporting…' : 'Export Report (.json)'}
        </Button>
      </div>
    </div>
  )
}
