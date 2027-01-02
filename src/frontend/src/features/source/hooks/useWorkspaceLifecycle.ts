import { useEffect, useState } from 'react'
import type { WorkspaceMode } from '../../../components/layout/Sidebar'
import { useWorkspaceOptional } from '../../../context/useWorkspace'
import { restoreWorkspace, saveWorkspace } from '../../../storage/workspaceStore'
import type { TsfSessionInfo } from '../../tsf/types'
import { rememberReturnedDigest } from '../sourceApi'
import type { SourcePreviewData, SourceVendor } from '../types'

const VENDOR_LABELS: Record<string, string> = {
  palo_alto: 'Palo Alto PAN-OS',
  fortigate: 'FortiGate FortiOS',
  checkpoint: 'Check Point',
  cisco_asa: 'Cisco ASA',
  cisco_ftd: 'Cisco FTD',
  juniper_srx: 'Juniper SRX',
}

function sourceReferencePreview(preview: SourcePreviewData | null): SourcePreviewData | null {
  const evidence = preview?.source_evidence
  if (preview?.vendor !== 'fortigate' || typeof evidence?.source_text !== 'string') return preview
  const reference = { ...evidence }
  delete reference.source_text
  return { ...preview, source_evidence: reference }
}

export function useWorkspaceLifecycle(params: {
  preview: SourcePreviewData | null
  setPreview: (preview: SourcePreviewData | null) => void
  vendor: SourceVendor
  setVendor: (vendor: SourceVendor) => void
  file: File | null
  tsfSession: TsfSessionInfo | null
  view: WorkspaceMode
  onError: (message: string) => void
}) {
  const { preview, setPreview, vendor, setVendor, file, tsfSession, view, onError } = params
  const workspace = useWorkspaceOptional()
  const [workspaceReady, setWorkspaceReady] = useState(false)
  const setWorkspaceMeta = workspace?.setWorkspaceMeta

  useEffect(() => {
    let active = true
    restoreWorkspace()
      .then((saved) => {
        if (!active) return
        if (
          saved.preview
          && (
            saved.preview.vendor === 'fortigate'
            || saved.preview.vendor === 'palo_alto'
            || saved.preview.vendor === 'checkpoint'
            || saved.preview.vendor === 'cisco_asa'
            || saved.preview.vendor === 'juniper_srx'
          )
        ) {
          const reference = sourceReferencePreview(saved.preview)
          rememberReturnedDigest(reference?.source_evidence, {
            source_digest: reference?.source_digest,
            evidence_id: reference?.evidence_id,
          })
          setPreview(reference)
          if (reference?.vendor) setVendor(reference.vendor)
        }
      })
      .catch((cause) => {
        if (active) onError(`Workspace restore failed: ${String(cause)}`)
      })
      .finally(() => {
        if (active) setWorkspaceReady(true)
      })
    return () => { active = false }
  }, [onError, setPreview, setVendor])

  useEffect(() => {
    if (workspaceReady) {
      const reference = sourceReferencePreview(preview)
      void saveWorkspace({ preview: reference?.source_evidence?.format === 'fmc-backup-session-v1' || reference?.tsf_origin ? null : reference }).catch((cause) => onError(`Workspace save failed: ${String(cause)}`))
    }
  }, [workspaceReady, preview, onError])

  useEffect(() => {
    if (!setWorkspaceMeta) return
    if (tsfSession && !preview) {
      setWorkspaceMeta({
        vendorLabel: 'Palo Alto TSF',
        filename: tsfSession.filename,
        activeSection: 'TSF Explorer',
        reportSections: [{ label: 'TSF Explorer', count: tsfSession.totalFiles }],
      })
      return
    }
    if (!preview) {
      setWorkspaceMeta(null)
      return
    }
    if (view === 'migration' || view === 'portable_cli') {
      setWorkspaceMeta({
        vendorLabel: VENDOR_LABELS[vendor] ?? 'Firewall',
        filename: String(preview.source_evidence?.source_name || file?.name || 'config'),
        activeSection: view === 'portable_cli' ? 'Portable CLI' : 'Convert Config',
        reportSections: [],
      })
    }
  }, [preview, tsfSession, view, vendor, file, setWorkspaceMeta])

  return {
    workspace,
    workspaceReady,
    vendorDisplay: VENDOR_LABELS[vendor] ?? 'Firewall',
  }
}
