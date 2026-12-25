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

const SOURCE_FILE_ACCEPT: Record<ReadSourceChoice, string | undefined> = {
  auto: undefined,
  fortigate: '.conf,.cfg,.txt,.json',
  palo_alto: '.xml,.json',
  checkpoint: undefined, // Gaia initial files may have arbitrary suffixes.
  cisco_asa: '.cfg,.txt,.conf,.json',
  juniper_srx: '.set,.txt,.conf,.json',
  fmc_backup: '.tar',
  tsf: '.zip,.tgz,.tar.gz',
}

export function readSourceFileAccept(choice: ReadSourceChoice, checkpointBackup = false): string | undefined {
  return choice === 'checkpoint' && checkpointBackup ? SOURCE_FILE_ACCEPT.tsf : SOURCE_FILE_ACCEPT[choice]
}

export function acceptsReadSourceFile(choice: ReadSourceChoice, filename: string, checkpointBackup = false): boolean {
  const name = filename.toLowerCase()
  if (choice === 'auto') return true
  if (choice === 'checkpoint' && !checkpointBackup) return /^initial|\.(json|txt|cfg)$/.test(name)
  return readSourceFileAccept(choice, checkpointBackup)?.split(',').some(extension => name.endsWith(extension)) ?? false
}

const CHECKPOINT_ARCHIVE_MARKERS = [
  'CPsuite-',
  'config/db/initial',
  'var/log/mgmt_backup_dump_gaia.gz',
  'fw1/conf/objects',
]

/** Inspect only the first 64 KiB to distinguish Check Point backups from PA TSF archives. */
export async function detectArchiveKind(file: File): Promise<'checkpoint_backup' | 'tsf'> {
  const bytes = new Uint8Array(await file.slice(0, 65536).arrayBuffer())
  let sample = ''
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b && typeof DecompressionStream === 'function') {
    const reader = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')).getReader()
    const decoder = new TextDecoder('latin1')
    try {
      while (sample.length < 262144) {
        const { value, done } = await reader.read()
        if (done) break
        if (value) sample += decoder.decode(value, { stream: true })
        if (CHECKPOINT_ARCHIVE_MARKERS.some(marker => sample.includes(marker))) {
          await reader.cancel().catch(() => {})
          return 'checkpoint_backup'
        }
      }
    } catch {
      // Truncated 64 KiB gzip slice is expected; inspect bytes decoded so far.
    } finally {
      reader.releaseLock()
    }
    if (CHECKPOINT_ARCHIVE_MARKERS.some(marker => sample.includes(marker))) return 'checkpoint_backup'
    return 'tsf'
  }
  sample = new TextDecoder('latin1').decode(bytes)
  return CHECKPOINT_ARCHIVE_MARKERS.some(marker => sample.includes(marker)) ? 'checkpoint_backup' : 'tsf'
}

export function readSourceVendor(choice: ReadSourceChoice): string {
  return choice === 'fmc_backup' || choice === 'tsf' ? 'auto' : choice
}
