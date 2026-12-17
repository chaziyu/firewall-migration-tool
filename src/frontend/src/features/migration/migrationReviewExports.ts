import type { UnifiedResultItem } from './adapters/contracts'

function csvCell(value: unknown): string {
  let text = String(value ?? '')
  // Prevent formula execution when the report is opened in Excel.
  if (/^[\s]*[=+\-@]/.test(text) || /^[\t\r\n]/.test(text)) text = "'" + text
  return '"' + text.replaceAll('"', '""') + '"'
}

function manualAction(detail: string): string {
  if (detail.includes('MANUAL_PSK_REQUIRED')) return 'Supply the approved pre-shared key securely on the target; verify both peers.'
  if (detail.includes('ACTIVE_OR_UNKNOWN_NAT_UNSUPPORTED')) return 'Review NAT translation, order and dependent policies; recreate and validate before activation.'
  if (detail.includes('EXISTING_TARGET_POLICY_INSERTION_NOT_PROVEN')) return 'Review destination policy order and insertion point; do not enable until proven.'
  if (detail.includes('UNVERIFIED_CAPABILITY')) return 'Verify target firmware capability and behavior before application.'
  if (detail.includes('NAT_SERVICE_TRANSLATION_UNSUPPORTED')) return 'Review service/port translation and dependent policy matches; recreate and validate manually.'
  return 'Review the technical reason and dependencies; configure or resolve manually before applying dependent traffic changes.'
}

export function buildManualTasksCsv(items: UnifiedResultItem[]): string {
  const rows = [['Category', 'Source', 'Scope', 'Target', 'Disposition', 'Reasons', 'Dependencies', 'Suggested next action']]
  for (const item of items) {
    rows.push([item.category, item.sourceName, item.scope ?? '', item.targetName, item.disposition, item.detail,
      Array.isArray(item.attributes?.dependencies) ? item.attributes.dependencies.join('; ') : '', manualAction(item.detail)])
  }
  return '\uFEFF' + rows.map((row) => row.map(csvCell).join(',')).join('\r\n') + '\r\n'
}
