import { getDesktopApi } from '../bridge'
import type { DesktopUpdateCheckResult, DesktopUpdateResult } from '../contracts'

export async function checkDesktopUpdate(): Promise<DesktopUpdateCheckResult | null> {
  const api = getDesktopApi()
  if (!api?.update_check) return null
  return api.update_check()
}

export async function downloadDesktopUpdate(): Promise<DesktopUpdateResult | null> {
  const api = getDesktopApi()
  if (!api?.update_download) return null
  return api.update_download()
}

export async function installDesktopUpdate(attemptId: string): Promise<DesktopUpdateResult | null> {
  const api = getDesktopApi()
  if (!api?.install_update) return null
  return api.install_update(attemptId)
}

export async function cancelDesktopUpdate(): Promise<boolean> {
  const api = getDesktopApi()
  if (!api?.update_cancel) return false
  return Boolean(await api.update_cancel())
}
