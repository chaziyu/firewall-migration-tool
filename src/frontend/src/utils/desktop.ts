export type {
  DesktopOpenResult,
  DesktopSaveResult,
  DesktopTransferResult,
  DesktopUpdateCheckResult,
  DesktopUpdateResult,
  NativeTaskEvent,
  PyWebViewApi,
} from '../platform/desktop/contracts'

export { getDesktopApi, isDesktopApp } from '../platform/desktop/bridge'
export { openFileWithDesktopApi, saveBlobWithFallback } from '../platform/desktop/files'
export { initDesktopRuntime } from '../platform/desktop/guards'
export { notifyDesktopBackendReady, subscribeToDesktopReset } from '../platform/desktop/lifecycle'
export { cancelNativeTask, subscribeToNativeTasks } from '../platform/desktop/tasks'
export {
  cancelDesktopUpdate,
  checkDesktopUpdate,
  downloadDesktopUpdate,
  installDesktopUpdate,
} from '../platform/desktop/updater/updateApi'
