(() => {
  let theme = 'light'
  try {
    theme = localStorage.getItem('fwmigrate-theme') === 'dark' ? 'dark' : 'light'
  } catch {
    // The default light theme works when storage is blocked.
  }
  document.documentElement.dataset.theme = theme
  const colorScheme = document.querySelector('meta[name="color-scheme"]')
  if (colorScheme) colorScheme.content = theme
})()
