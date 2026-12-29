(() => {
  let theme = 'light'
  try {
    let savedTheme
    try {
      savedTheme = JSON.parse(localStorage.getItem('fwmigrate-user-preferences') || 'null')?.theme
    } catch {
      // Fall back to legacy theme if the preference record is malformed.
    }
    theme = savedTheme === 'dark' || savedTheme === 'light'
      ? savedTheme
      : localStorage.getItem('fwmigrate-theme') === 'dark' ? 'dark' : 'light'
  } catch {
    // The default light theme works when storage is blocked.
  }
  document.documentElement.dataset.theme = theme
  const colorScheme = document.querySelector('meta[name="color-scheme"]')
  if (colorScheme) colorScheme.content = theme
  const themeColor = document.querySelector('meta[name="theme-color"]')
  if (themeColor) themeColor.content = theme === 'dark' ? '#0f172a' : '#ffffff'
})()
