export type DetectedUploadKind =
  | 'fortigate'
  | 'palo_alto'
  | 'checkpoint'
  | 'cisco_asa'
  | 'cisco_ftd'
  | 'juniper_srx'
  | 'tsf'
  | 'fmc_backup'
  | 'unknown'

const SNAPSHOT_VENDOR_KINDS: Array<[string, DetectedUploadKind]> = [
  ['cisco_ftd', 'cisco_ftd'],
  ['checkpoint', 'checkpoint'],
  ['cisco_asa', 'cisco_asa'],
  ['fortigate', 'fortigate'],
  ['palo_alto', 'palo_alto'],
  ['juniper_srx', 'juniper_srx'],
]

export function detectUploadKindFromContent(filename: string, sampleText?: string): DetectedUploadKind {
  const sample = (sampleText ?? '').trimStart()
  if (sample.startsWith('{')) {
    if (sample.includes('"fwmigrate-collection-snapshot-v1"')) {
      for (const [vendorId, kind] of SNAPSHOT_VENDOR_KINDS) {
        if (sample.includes(`"${vendorId}"`)) return kind
      }
    }
    if (
      sample.includes('"cisco-fmc-rest-export-v1"') ||
      ((sample.includes('"fmc-rest-api"') || sample.includes('"cisco-fmc-rest-api"')) &&
        (sample.includes('"access_policies"') ||
          sample.includes('"nat_policies"') ||
          sample.includes('"objects"') ||
          sample.includes('"devices"')))
    ) {
      return 'cisco_ftd'
    }
    if (sample.includes('"checkpoint-export-v1"') || sample.includes('"responses"')) {
      return 'checkpoint'
    }
  }
  return detectUploadKind(filename)
}

export function detectUploadKind(filename: string): DetectedUploadKind {
  const base = filename.trim().replace(/^.*[\\/]/, '').toLowerCase()
  if (!base) return 'unknown'
  if (base.endsWith('.tar')) return 'fmc_backup'
  if (base.endsWith('.xml')) return 'palo_alto'
  if (base.endsWith('.set')) return 'juniper_srx'
  if (base.endsWith('.conf') || base.endsWith('.cfg') || base.endsWith('.txt')) return 'fortigate'
  if (base.endsWith('.json')) return 'checkpoint'
  if (base.endsWith('.zip') || base.endsWith('.tgz') || base.endsWith('.tar.gz')) return 'tsf'
  if (!base.includes('.') || base.startsWith('initial')) return 'checkpoint'
  return 'unknown'
}


export type ReadSourceChoice = 'auto' | 'fortigate' | 'palo_alto' | 'checkpoint' | 'cisco_asa' | 'juniper_srx' | 'fmc_backup' | 'tsf'

export function acceptsReadSourceFile(choice: ReadSourceChoice, filename: string, checkpointBackup = false): boolean {
  const name = filename.toLowerCase()
  if (choice === 'auto') return true
  if (choice === 'fmc_backup') return name.endsWith('.tar')
  if (choice === 'tsf') return /\.(zip|tgz|tar\.gz)$/.test(name)
  if (choice === 'checkpoint' && checkpointBackup) return /\.(tgz|tar\.gz)$/.test(name)
  if (choice === 'checkpoint') return /^initial(?:\..*)?$|\.(json|txt|cfg)$/.test(name)
  if (choice === 'palo_alto') return /\.(xml|json)$/.test(name)
  if (choice === 'juniper_srx') return /\.(set|txt|conf|json)$/.test(name)
  return /\.(conf|cfg|txt|json)$/.test(name)
}

export function readSourceVendor(choice: ReadSourceChoice): string {
  return choice === 'fmc_backup' || choice === 'tsf' ? 'auto' : choice
}
