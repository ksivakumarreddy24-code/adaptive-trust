import { useEffect, useState } from 'react'

// Read the saved theme so the user's choice stays the same after refresh.
export function useAdaptiveTheme() {
  const [theme, setTheme] = useState(() => {
    try {
      return localStorage.getItem('adaptivetrust.theme') || 'dark'
    } catch {
      return 'dark'
    }
  })

  // Apply the selected theme to the whole application.
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try {
      localStorage.setItem('adaptivetrust.theme', theme)
    } catch {
      // The app still works if browser storage is unavailable.
    }
  }, [theme])

  // Switch between dark and light mode.
  const toggleTheme = () => setTheme((current) => current === 'dark' ? 'light' : 'dark')
  return [theme, toggleTheme]
}
