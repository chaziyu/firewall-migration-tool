import type { PlatformCapabilities } from './contracts'
import { getDesktopApi, isDesktopApp } from './desktop/bridge'

export function getPlatformCapabilities(): PlatformCapabilities {
  const api = getDesktopApi()
  return {
    isDesktop: isDesktopApp(),
    hasNativeOpenDialog: Boolean(api?.open_file),
    hasNativeSaveDialog: Boolean(api?.save_transfer || api?.save_file || api?.download_file),
    hasNativeUpdater: Boolean(api?.update_check),
  }
}

export { isDesktopApp }
