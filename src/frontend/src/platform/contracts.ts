export type SaveBlobResult = {
  status: 'saved' | 'cancelled' | 'downloaded'
  filename: string
  path?: string
}

export interface PlatformCapabilities {
  isDesktop: boolean
  hasNativeOpenDialog: boolean
  hasNativeSaveDialog: boolean
  hasNativeUpdater: boolean
}
