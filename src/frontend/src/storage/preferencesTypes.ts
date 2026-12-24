export type ThemeMode = 'light' | 'dark'
export type ExcelProfile = 'fast' | 'full'

export type UserPreferences = {
  schema_version: 1
  theme?: ThemeMode
  theme_color?: string
  excel_profiles: Record<string, ExcelProfile>
  report_columns: Record<string, string[]>
}

export type PreferencePatch = Partial<Pick<UserPreferences, 'theme' | 'theme_color'>> & {
  excel_profiles?: Record<string, ExcelProfile>
  report_columns?: Record<string, string[]>
}
