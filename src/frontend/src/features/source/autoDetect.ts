export type DetectedUploadKind = 'fortigate' | 'palo_alto' | 'checkpoint' | 'cisco_asa' | 'juniper_srx' | 'tsf' | 'unknown'

export function detectUploadKind(filename: string): DetectedUploadKind {
  const base = filename.trim().replace(/^.*[\\/]/, '').toLowerCase()
  if (!base) return 'unknown'
  if (base.endsWith('.xml')) return 'palo_alto'
  if (base.endsWith('.set')) return 'juniper_srx'
  if (base.endsWith('.conf') || base.endsWith('.cfg') || base.endsWith('.txt')) return 'fortigate'
  if (base.endsWith('.json')) return 'checkpoint'
  if (base.endsWith('.zip') || base.endsWith('.tgz') || base.endsWith('.tar.gz')) return 'tsf'
  if (!base.includes('.') || base.startsWith('initial')) return 'checkpoint'
  return 'unknown'
}
