import { getDesktopApi } from './bridge'
import type { NativeTaskEvent } from './contracts'

export function subscribeToNativeTasks(listener: (task: NativeTaskEvent) => void): () => void {
  const onEvent = (event: Event) => {
    const detail = (event as CustomEvent<{ name?: string; payload?: NativeTaskEvent }>).detail
    if (detail?.name === 'native_task' && detail.payload) listener(detail.payload)
  }
  window.addEventListener('fw-native-event', onEvent)
  return () => window.removeEventListener('fw-native-event', onEvent)
}

export async function cancelNativeTask(taskId: string): Promise<boolean> {
  const api = getDesktopApi()
  if (!api?.cancel_task || !taskId) return false
  return Boolean(await api.cancel_task(taskId))
}
