import { Button } from '../../../components/common/Button'
import { StatusText } from '../../../components/common/StatusText'
import { ToolbarDisclosure } from '../../../components/templates/ToolbarDisclosure'
import type { ConversionOutputSummary } from '../types'

interface Props {
  output: ConversionOutputSummary
  exporting: string | null
  busy: boolean
  onExport: (format: 'commands' | 'bundle' | 'report') => void
}

export function ExportControls({ output, exporting, busy, onExport }: Props) {
  const disabled = busy || exporting !== null
  return <ToolbarDisclosure label={exporting ? 'Exporting…' : 'Export'} align="end">
    <StatusText tone="muted">Offline candidate — verify target before applying.</StatusText>
    <Button type="button" size="compact" disabled={disabled || !output.export_available} onClick={() => onExport('commands')}>
      {output.is_partial ? 'Export partial config' : 'Export Config'}
    </Button>
    <Button type="button" variant="secondary" size="compact" disabled={disabled || !output.export_available} onClick={() => onExport('bundle')}>Export Bundle (.zip)</Button>
    <Button type="button" variant="secondary" size="compact" disabled={disabled} onClick={() => onExport('report')}>Export Report (.json)</Button>
  </ToolbarDisclosure>
}
