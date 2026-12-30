export type ThemeMode = 'light' | 'dark'
export type ExcelProfile = 'fast' | 'full'

export type UserPreferences = {
  schema_version: 1
  theme?: ThemeMode
  zoom?: number
  excel_profiles: Record<string, ExcelProfile>
  report_columns: Record<string, string[]>
}

export type PreferencePatch = Partial<Pick<UserPreferences, 'theme' | 'zoom'>> & {
  excel_profiles?: Record<string, ExcelProfile>
  report_columns?: Record<string, string[]>
}
