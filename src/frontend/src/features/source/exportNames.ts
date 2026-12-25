const VENDOR_NAMES: Record<string, string> = {
  fortigate: 'FortiGate', palo_alto: 'PAN-OS', juniper_srx: 'Juniper-SRX',
  cisco_asa: 'Cisco-ASA', cisco_ftd: 'Cisco-FMC', checkpoint: 'Check-Point',
}

function safeName(value: string, fallback: string) {
  return value.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._]+|[._]+$/g, '') || fallback
}

export function reportExportName(source: string | undefined, vendor: string | undefined, report: string, extension: 'csv' | 'xlsx') {
  const stem = (source || '').replace(/^.*[\\/]/, '').replace(/(?:\.tar\.gz|\.[^.]+)$/i, '')
  const name = vendor || 'source'
  return `${safeName(stem, 'Configuration')}_${VENDOR_NAMES[name] || safeName(name, 'source')}_${safeName(report, 'Report')}.${extension}`
}
