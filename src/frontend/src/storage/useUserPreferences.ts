import { useSyncExternalStore } from 'react'
import { preferences, subscribePreferences } from './preferencesStore'

export function useUserPreferences() {
  return useSyncExternalStore(subscribePreferences, preferences, preferences)
}
