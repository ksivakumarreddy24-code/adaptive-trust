import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.jsx'
import OnboardingPortal from './OnboardingPortal.jsx'

// Choose a separate onboarding page when the browser opens one of these URLs.
const path = window.location.pathname
const portalMode = path === '/platform-admin' ? 'platform' : path === '/apply-organisation' ? 'apply' : path === '/accept-invitation' ? 'invite' : path === '/reset-password' ? 'reset' : null

createRoot(document.getElementById('root')).render(
  <StrictMode>
    {portalMode ? <OnboardingPortal mode={portalMode} /> : <App />}
  </StrictMode>,
)
