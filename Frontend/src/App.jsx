import { useEffect, useMemo, useState } from 'react'
import './App.css'
import { useAdaptiveTheme } from './hooks/useAdaptiveTheme'
import ThemeToggle from './components/ThemeToggle'
import GlobalLocationMap from './components/GlobalLocationMap'
import LocationManagement from './components/LocationManagement'
import SecurityIntelligence from './components/SecurityIntelligence'
import PolicySettings from './components/PolicySettings'
import SystemSimulator from './components/SystemSimulator'
import RoleManagement from './components/RoleManagement'
import OrganisationSettings from './components/OrganisationSettings'
import {
  getOrCreateBrowserIdentity,
  getBrowserIdentity,
  saveBrowserDeviceId,
  signBrowserChallenge,
} from './services/deviceIdentity'

import {
  login,
  getHealth,
  lookupOrganisation,
  getDashboardSummary,
  getDashboardEvents,
  getDevices,
  approveDevice,
  revokeDevice,
  getMySessions,
  revokeSession,
  getHospitalRecords,
  verifyMfaLogin,
  createSessionDeviceChallenge,
  verifySessionDeviceChallenge,
} from './services/api'


const DEMO_ORGANISATION_ID = import.meta.env.VITE_ORGANISATION_ID || import.meta.env.VITE_organisationId
function deviceStorageKey(organisationId, email) {
  return `adaptivetrust.device.${organisationId}.${email.trim().toLowerCase()}`
}
async function registrationApi(path, options = {}, token = '') {
  const response = await fetch(`/api${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...options.headers,
    },
  })

  const data = await response.json().catch(() => ({}))

  if (!response.ok) {
    const detail = data.detail
    throw new Error(
      typeof detail === 'string'
        ? detail
        : detail?.[0]?.msg || data.message || 'Request failed.'
    )
  }

  return data
}
function formatDate(value) {
  if (!value) return 'N/A'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'N/A'
  return date.toLocaleString()
}

function shortId(value) {
  if (!value) return '—'
  return `${String(value).slice(0, 8)}…`
}

function getRiskTone(score) {
  if (score >= 70) return 'high'
  if (score >= 35) return 'medium'
  return 'low'
}

function MetricCard({ icon, label, value, note, tone = 'green' }) {
  return (
    <article className={`metric-card metric-${tone}`}>
      <div className="metric-top">
        <span className="metric-label">{label}</span>
        <span className="metric-icon">{icon}</span>
      </div>
      <div className="metric-value">{value ?? '—'}</div>
      <div className="metric-note"><span className="tiny-pulse" />{note}</div>
    </article>
  )
}
  // Keep the list of new user requests so an organisation admin can review them.
function App() {
const [theme, toggleTheme] = useAdaptiveTheme()
const [deviceName, setDeviceName] = useState('My Browser')
const [enrollMfaCode, setEnrollMfaCode] = useState('')
const [enrollEmailOtp, setEnrollEmailOtp] = useState('')
const [otpRequested, setOtpRequested] = useState(false)
const [showEnrollPassword, setShowEnrollPassword] = useState(false)
const [authMode, setAuthMode] = useState('login')
const [registerName, setRegisterName] = useState('')
const [registerEmail, setRegisterEmail] = useState('')
const [registerPassword, setRegisterPassword] = useState('')
const [showRegisterPassword, setShowRegisterPassword] = useState(false)
const [registerRole, setRegisterRole] = useState('doctor')
const [registrationRoles, setRegistrationRoles] = useState([])
const [pendingUsers, setPendingUsers] = useState([])
const [organisationId, setOrganisationId] = useState(
  () => localStorage.getItem("adaptivetrust.organisation_id") ||
    DEMO_ORGANISATION_ID || ""
)
const [organisationName, setOrganisationName] = useState(
  () => localStorage.getItem("adaptivetrust.organisation_name") ||
    "AdaptiveTrust Hospital Demo"
)
useEffect(() => {
  if (organisationId) {
    localStorage.setItem("adaptivetrust.organisation_id", organisationId)
  }

  localStorage.setItem("adaptivetrust.organisation_name", organisationName)
}, [organisationId, organisationName])
const [organisationCode, setOrganisationCode] = useState("")


  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  // const [deviceId, setDeviceId] = useState('')
  const [, setDeviceId] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [pendingMfa, setPendingMfa] = useState(null)
  const [mfaCode, setMfaCode] = useState('')

  const [token, setToken] = useState('')
  const [currentSessionId, setCurrentSessionId] = useState('')
  const [user, setUser] = useState(null)

  const [summary, setSummary] = useState(null)
  const [events, setEvents] = useState([])
  const [devices, setDevices] = useState([])
  const [sessions, setSessions] = useState([])
  const [hospitalRecords, setHospitalRecords] = useState([])

  const [health, setHealth] = useState('Checking')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

useEffect(() => {
  if (authMode !== 'register' || !organisationCode.trim()) return undefined
  let cancelled = false
  ;(async () => {
    try {
      const organisation = await lookupOrganisation(organisationCode)
      const roles = await registrationApi(`/public/organisations/${organisation.organisation_id}/registration-roles`)
      if (!cancelled) {
        setOrganisationId(organisation.organisation_id)
        setOrganisationName(organisation.organisation_name)
        setRegistrationRoles(Array.isArray(roles) ? roles : [])
        setRegisterRole(roles[0]?.key || '')
      }
    } catch (err) {
      if (!cancelled) setError(err.message || 'Could not load registration roles.')
    }
  })()
  return () => { cancelled = true }
}, [authMode, organisationCode])
  const [message, setMessage] = useState('')
  const [activeSection, setActiveSection] = useState('overview')
  const [eventFilter, setEventFilter] = useState('all')
  const [searchTerm, setSearchTerm] = useState('')
  const [sidebarOpen, setSidebarOpen] = useState(false)

  async function completeDeviceVerifiedLogin(session, authenticatedUser, accountEmail, registeredDeviceId,activeOrganisationId
) {
    const sessionToken = session?.session_token
    const sessionId = session?.session_id

    if (!sessionToken || !sessionId) {
      throw new Error('Authentication did not return a valid session.')
    }

    const identityId = `${activeOrganisationId}:${accountEmail.trim().toLowerCase()}`
    const challenge = await createSessionDeviceChallenge(sessionId, sessionToken)
    const signature = await signBrowserChallenge(
      identityId,
      registeredDeviceId,
      challenge.nonce
    )

    const verification = await verifySessionDeviceChallenge(
      sessionId,
      sessionToken,
      challenge.nonce,
      signature
    )

    if (verification.verified !== true) {
      throw new Error('This browser could not prove its registered device identity.')
    }

    setCurrentSessionId(sessionId)
    setToken(sessionToken)
    setUser(authenticatedUser)
    setPassword('')
    setMessage('Device identity verified. Secure session established.')
  }

  async function handleLogin(event) {
  event.preventDefault()
  setLoading(true)
  setError('')
  setMessage('')

  try {
    const normalizedEmail = email.trim().toLowerCase()

    if (!normalizedEmail || !password) {
      throw new Error('Enter your email address and password.')
    }

    const organisation = await lookupOrganisation(organisationCode)
    const activeOrganisationId = organisation.organisation_id

setOrganisationId(activeOrganisationId)
setOrganisationName(organisation.organisation_name)
    const identityId = `${activeOrganisationId}:${normalizedEmail}`
    const browserIdentity = await getBrowserIdentity(identityId)
    const registeredDeviceId = browserIdentity.deviceId

    setDeviceId(registeredDeviceId)

    const result = await login({
      organisation_id: activeOrganisationId,
      email: normalizedEmail,
      password,
      device_id: registeredDeviceId,
    })

    if (!['admin', 'doctor', 'nurse'].includes(result.user?.role)) {
      throw new Error('Your account role is not enabled for this hospital demo.')
    }

    if (result.mfa_required && result.challenge_id && result.challenge_token) {
      setPendingMfa({
        challenge_id: result.challenge_id,
        challenge_token: result.challenge_token,
        user: result.user,
        deviceId: registeredDeviceId,
        organisationId: activeOrganisationId,
      })
      setPassword('')
      return
    }

    const session = result.session || result

    if (!session.session_token || !session.session_id) {
      throw new Error(
        result.message ||
        'Login did not return a session. If MFA is enabled, complete the MFA verification flow.'
      )
    }

    await completeDeviceVerifiedLogin(
      session,
      result.user,
      normalizedEmail,
      registeredDeviceId,
      activeOrganisationId
    )
  } catch (err) {
    setError(err.message || 'Unable to sign in.')
  } finally {
    setLoading(false)
  }
}

  async function handleRegister(event) {
    event.preventDefault()
    setLoading(true)
    setError('')
    setMessage('')

    const organisation = await lookupOrganisation(organisationCode)
    const activeOrganisationId = organisation.organisation_id

    setOrganisationId(activeOrganisationId)
    setOrganisationName(organisation.organisation_name)
    try {
      await registrationApi('/auth/register', {
        method: 'POST',
        body: JSON.stringify({
          organisation_id: activeOrganisationId,
          full_name: registerName.trim(),
          email: registerEmail.trim().toLowerCase(),
          password: registerPassword,
          role: registerRole,
        }),
      })

      setRegisterPassword('')
      setRegisterName('')
      setRegisterEmail('')
      setAuthMode('login')
      setMessage(
        'Registration submitted. Your account is pending administrator approval. You can sign in after approval and device registration.'
      )
    } catch (err) {
      setError(err.message || 'Registration failed.')
    } finally {
      setLoading(false)
    }
  }
async function handleRequestEnrollmentOtp() {
  setLoading(true)
  setError('')
  setMessage('')

  try {
    const normalizedEmail = email.trim().toLowerCase()

    if (!normalizedEmail || !password) {
      throw new Error('Enter your account email and password first.')
    }

    await registrationApi('/auth/devices/email-otp/request', {
      method: 'POST',
      body: JSON.stringify({
        organisation_id: DEMO_ORGANISATION_ID,
        email: normalizedEmail,
        password,
      }),
    })

    setEmail(normalizedEmail)
    setOtpRequested(true)
    setEnrollEmailOtp('')
    setMessage('Verification code sent. Check your registered email.')
  } catch (err) {
    setError(err.message || 'Could not send the verification code.')
  } finally {
    setLoading(false)
  }
}
  async function handleEnrollBrowser(event) {
    event.preventDefault()

    setLoading(true)
    setError('')
    setMessage('')

    const normalizedEmail = email.trim().toLowerCase()
    const identityId = `${organisationId}:${normalizedEmail}`

    try {
      // Generate or reuse this browser's Ed25519 identity.
      const identity = await getOrCreateBrowserIdentity(identityId)

      const result = await registrationApi('/auth/devices/register', {
        method: 'POST',
        body: JSON.stringify({
          organisation_id: organisationId,
          email: normalizedEmail,
          password,
          device_name: deviceName.trim(),
          email_otp: enrollEmailOtp,
          public_key: identity.publicKey,
          mfa_code: enrollMfaCode || null,
        }),
      })

      // Save the returned device ID locally.
      await saveBrowserDeviceId(identityId, result.device_id)

      localStorage.setItem(
        deviceStorageKey(organisationId, normalizedEmail),
        result.device_id
      )


      setEmail(normalizedEmail)
      setDeviceId(result.device_id)
      setPassword('')
      setEnrollMfaCode('')
      setEnrollEmailOtp('')
      setOtpRequested(false)
      setAuthMode('login')

      setMessage(
        `Browser registered successfully. Device ID: ${result.device_id}. Waiting for administrator approval.`
      )
    } catch (err) {
      setError(err.message || 'Browser registration failed.')
    } finally {
      setLoading(false)
    }
  }


  async function handleMfaVerification(event) {
    event.preventDefault()
    setLoading(true)
    setError('')
    try {
      const result = await verifyMfaLogin(pendingMfa, mfaCode)
      if (!result.session_token) {
        throw new Error('MFA verification did not return a session token.')
      }
      await completeDeviceVerifiedLogin(
        result,
        pendingMfa.user,
        pendingMfa.user.email,
        pendingMfa.deviceId,
        pendingMfa.organisationId
      )
      setPendingMfa(null)
      setMfaCode('')
    } catch (err) {
      setError(err.message || 'MFA verification failed.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    getHealth()
      .then(() => setHealth('Online'))
      .catch(() => setHealth('Offline'))
  }, [])

  useEffect(() => {
    if (!token) return undefined

    let cancelled = false

    async function loadDashboard() {
      setLoading(true)
      setError('')

      try {
        if (user?.role !== 'admin') {
          const [recordData, sessionData] = await Promise.all([
            getHospitalRecords(token),
            getMySessions(token),
          ])
          if (cancelled) return
          setHospitalRecords(recordData.records || [])
          setSessions(Array.isArray(sessionData) ? sessionData : sessionData.sessions || [])
          try {
  const pendingData = await registrationApi(
    `/organisations/${organisationId}/users/pending`,
    {},
    token
  )
  if (!cancelled) {
    setPendingUsers(
      Array.isArray(pendingData)
        ? pendingData
        : pendingData.users || []
    )
  }
} catch {
  if (!cancelled) setPendingUsers([])
}
        } else {
          const [summaryData, eventData, deviceData, sessionData] =
            await Promise.all([
              getDashboardSummary(organisationId, token),
              getDashboardEvents(organisationId, token),
              getDevices(organisationId, token),
              getMySessions(token),
            ])
          if (cancelled) return
          setSummary(summaryData)
          setEvents(Array.isArray(eventData) ? eventData : eventData.events || [])
          setDevices(Array.isArray(deviceData) ? deviceData : deviceData.devices || [])
          setSessions(Array.isArray(sessionData) ? sessionData : sessionData.sessions || [])
          try {
  const pendingData = await registrationApi(
    `/organisations/${organisationId}/users/pending`,
    {},
    token
  )
  setPendingUsers(
    Array.isArray(pendingData)
      ? pendingData
      : pendingData.users || []
  )
} catch {
  setPendingUsers([])
}
        }
      } catch (err) {
        if (!cancelled) setError(err.message || 'Unable to load dashboard data.')
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    loadDashboard()
    return () => { cancelled = true }
  }, [token, user,organisationId])

  async function refreshDashboard() {
    if (!token) return

    setLoading(true)
    setError('')
    setMessage('')

    try {
      if (user?.role !== 'admin') {
        const [recordData, sessionData] = await Promise.all([
          getHospitalRecords(token), getMySessions(token),
        ])
        setHospitalRecords(recordData.records || [])
        setSessions(Array.isArray(sessionData) ? sessionData : sessionData.sessions || [])
      } else {
        const [summaryData, eventData, deviceData, sessionData] =
          await Promise.all([
            getDashboardSummary(organisationId, token),
            getDashboardEvents(organisationId, token),
            getDevices(organisationId, token),
            getMySessions(token),
          ])
        setSummary(summaryData)
        setEvents(Array.isArray(eventData) ? eventData : eventData.events || [])
        setDevices(Array.isArray(deviceData) ? deviceData : deviceData.devices || [])
        setSessions(Array.isArray(sessionData) ? sessionData : sessionData.sessions || [])
      }
      setMessage('Data refreshed.')
    } catch (err) {
      setError(err.message || 'Refresh failed.')
    } finally {
      setLoading(false)
    }
  }

async function handleApproveUser(id) {
  setError('')
  setMessage('')

  try {
    await registrationApi(
      `/organisations/${organisationId}/users/${id}/approve`,
      { method: 'POST' },
      token
    )

    // Refresh the pending-user list immediately.
    const pendingData = await registrationApi(
      `/organisations/${organisationId}/users/pending`,
      {},
      token
    )

    setPendingUsers(
      Array.isArray(pendingData)
        ? pendingData
        : pendingData.users || []
    )

    // Refresh the other dashboard data.
    await refreshDashboard()

    // Set this after refreshDashboard, because it clears old messages.
    setMessage('User account approved successfully.')
  } catch (err) {
    setError(err.message || 'User approval failed.')
  }
}

  async function handleRejectUser(id) {
    setError('')
    setMessage('')
    try {
      await registrationApi(
        `/organisations/${organisationId}/users/${id}/reject`,
        { method: 'POST' },
        token
      )
      const pendingData = await registrationApi(
        `/organisations/${organisationId}/users/pending`,
        {},
        token
      )
      setPendingUsers(Array.isArray(pendingData) ? pendingData : pendingData.users || [])
      setMessage('User access request rejected.')
    } catch (err) {
      setError(err.message || 'User rejection failed.')
    }
  }

  async function handleApproveDevice(id) {
  setError('')
  setMessage('')

  try {
    await approveDevice(organisationId, id, token)
    setMessage('Device approved successfully.')
    await refreshDashboard()
  } catch (err) {
    setError(err.message || 'Device approval failed.')
  }
}

  async function handleRevokeDevice(id) {
    if (!window.confirm('Revoke this device and its active sessions?')) return
    setError('')
    setMessage('')
    try {
      await revokeDevice(organisationId, id, token)
      setMessage('Device revocation request completed.')
      await refreshDashboard()
    } catch (err) {
      setError(err.message || 'Device revocation failed.')
    }
  }

  async function handleRevokeSession(id) {
    if (!window.confirm('Are you sure you want to revoke this session?')) return
    setError('')
    setMessage('')
    try {
      await revokeSession(id, token)
      if (id === currentSessionId) {
        handleLogout()
        return
      }
      setMessage('Session revoked successfully.')
      await refreshDashboard()
    } catch (err) {
      setError(err.message || 'Session revocation failed.')
    }
  }

  function handleLogout() {
    setPendingUsers([])
    setAuthMode('login')
    setRegisterPassword('')
    setRegisterName('')
    setRegisterEmail('')
    setToken('')
    setCurrentSessionId('')
    setUser(null)
    setSummary(null)
    setEvents([])
    setDevices([])
    setSessions([])
    setHospitalRecords([])
    setPassword('')
    setPendingMfa(null)
    setMfaCode('')
    setError('')
    setMessage('')
    setActiveSection('overview')
  }

  const activeSessions = summary?.sessions?.active ?? sessions.filter((item) => item.status === 'active').length
  const totalDevices = summary?.devices?.total ?? devices.length
  const activeDevices = summary?.devices?.active ?? devices.filter((item) => item.status === 'active').length
  const pendingDevices = devices.filter((item) => item.status === 'pending').length
  const deniedEvents = summary?.security_events_last_24_hours?.restricted_or_denied ?? '—'

  const riskEvents = useMemo(
    () => events.filter((item) => Number.isFinite(Number(item.risk_score))),
    [events]
  )
  const averageRisk = riskEvents.length
    ? Math.round(riskEvents.reduce((total, item) => total + Number(item.risk_score), 0) / riskEvents.length)
    : null

  const filteredEvents = useMemo(() => {
    return events.filter((item) => {
      const text = `${item.event_type || ''} ${item.decision || ''} ${item.risk_score ?? ''}`.toLowerCase()
      const matchesSearch = text.includes(searchTerm.toLowerCase())
      const decision = String(item.decision || '').toLowerCase()
      const matchesFilter =
        eventFilter === 'all' ||
        (eventFilter === 'denied' && (decision.includes('deny') || decision.includes('restrict') || decision.includes('block'))) ||
        (eventFilter === 'allowed' && (decision.includes('allow') || decision.includes('monitor')))
      return matchesSearch && matchesFilter
    })
  }, [events, eventFilter, searchTerm])

  const eventBars = useMemo(() => {
    const latest = riskEvents.slice(0, 8).reverse()
    return latest.map((item, index) => ({
      label: `E${index + 1}`,
      score: Math.max(0, Math.min(100, Number(item.risk_score))),
      type: item.event_type || 'Event',
    }))
  }, [riskEvents])

  if (user && user.role !== 'admin') {
    return (
      <main className="clinical-shell">
        <header className="clinical-topbar">
          <div className="login-brand"><span className="brand-mark"><span /></span><span>ADAPTIVE<span className="brand-light">TRUST</span></span></div>
          <div className="clinical-user"><ThemeToggle theme={theme} onToggle={toggleTheme} /><span>{user.name || user.email}</span><b>{user.role.toUpperCase()}</b><button onClick={handleLogout}>Sign out</button></div>
        </header>
        <section className="clinical-content">
          <div className="clinical-heading"><div><span className="eyebrow"><span className="live-dot" /> PROTECTED HOSPITAL WORKSPACE</span><h1>Welcome, {user.name || user.role}</h1><p>Patient access is protected by AdaptiveTrust continuous session checks.</p></div><button className="refresh-button" onClick={refreshDashboard} disabled={loading}>{loading ? 'Refreshing…' : 'Refresh records'}</button></div>
          {error && <div className="notice notice-error">{error}</div>}
          {message && <div className="notice notice-success">{message}</div>}
          <div className="clinical-summary"><div><strong>{hospitalRecords.length}</strong><span>Assigned patients</span></div><div><strong>{sessions.filter((item) => item.status === 'active').length}</strong><span>Active sessions</span></div><div><strong>Protected</strong><span>AdaptiveTrust gateway</span></div></div>
          <h2>Patient records</h2>
          {hospitalRecords.length === 0 ? <div className="clinical-empty">No patients are currently assigned to this account.</div> : <div className="patient-grid">{hospitalRecords.map((patient) => <article className="patient-card" key={patient.patient_id}><div className="patient-card-top"><span>{patient.patient_code}</span><b>{patient.department}</b></div><h3>{patient.full_name}</h3><p>{patient.age} years · {patient.sex}</p><div className="patient-records">{patient.records?.length ? patient.records.map((record) => <div className="patient-record" key={record.record_id}><div><strong>{record.record_type.replaceAll('_', ' ')}</strong><small>{formatDate(record.created_at)}</small></div><p>{record.content}</p></div>) : <small>No records available.</small>}</div></article>)}</div>}
          <footer className="clinical-footer">ADAPTIVETRUST · ZERO-TRUST HOSPITAL ACCESS · {user.role.toUpperCase()}</footer>
        </section>
      </main>
    )
  }

  function navigate(section) {
    setActiveSection(section)
    setSidebarOpen(false)
    document.getElementById(section)?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }

  if (!user) {
    return (
      <main className="login-screen">
        <ThemeToggle theme={theme} onToggle={toggleTheme} />
        <div className="login-orb orb-one" />
        <div className="login-orb orb-two" />
        <div className="login-grid" />
        <section className="login-shell">
          <div className="login-visual">
            <div className="login-brand">
              <span className="brand-mark"><span /></span>
              <span>ADAPTIVE<span className="brand-light">TRUST</span></span>
            </div>
            <div className="login-visual-copy">
              <div className="eyebrow"><span className="live-dot" /> ZERO-TRUST SECURITY PLATFORM</div>
              <h1>Trust is not<br /><span>given.</span><br />It is verified.</h1>
              <p>Intelligent access protection for every identity, device and session.</p>
            </div>
            <div className="login-visual-stats">
              <div><strong>24/7</strong><span>Continuous monitoring</span></div>
              <div><strong>360°</strong><span>Adaptive protection</span></div>
            </div>
            <div className="orbit orbit-large"><i /><i /><i /></div>
            <div className="orbit orbit-small"><i /></div>
          </div>

          <div className="login-form-side">
            <div className="mobile-brand">
              <span className="brand-mark"><span /></span>
              <strong>ADAPTIVE<span className="brand-light">TRUST</span></strong>
            </div>
            <div className="login-heading">
              <div className="eyebrow">SECURE ACCESS PORTAL</div>
              <h2>Welcome back</h2>
              <p>Sign in to your security command centre.</p>
            </div>

           {/* {!pendingMfa && authMode === 'login' && <form className="login-form" onSubmit={handleLogin}> 
              <label htmlFor="email">Email address</label>
              <div className="input-wrap">
                <span className="input-icon">✉</span>
                <input id="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="admin@hospital-demo.test" autoComplete="username" required />
              </div> */}
              {!pendingMfa && authMode === 'login' && <form className="login-form" onSubmit={handleLogin}> 
                <label htmlFor="organisationCode">Organisation code</label>
                <div className="input-wrap">
                  <span className="input-icon">⌂</span>
                  <input
                    id="organisationCode"
                    type="text"
                    value={organisationCode}
                    onChange={(event) =>
                      setOrganisationCode(event.target.value.toUpperCase())
                    }
                    placeholder="Organisation code (e.g. AT-B9B8CD3F57)"
                    required
                  />
                </div>

  <label htmlFor="email">Email address</label>
  <div className="input-wrap">
    <span className="input-icon">✉</span>
    <input id="email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="admin@hospital-demo.test" autoComplete="username" required />
  </div>

              <label htmlFor="password">Password</label>
              <div className="input-wrap">
                <span className="input-icon">⌑</span>
                <input id="password" type={showPassword ? 'text' : 'password'} value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Enter your password" autoComplete="current-password" required />
                <button className="show-password" type="button" onClick={() => setShowPassword((value) => !value)}>{showPassword ? 'HIDE' : 'SHOW'}</button>
              </div>

              {/* <label htmlFor="deviceId">Registered device ID</label> */}
              {/* <div className="input-wrap">
                <span className="input-icon">▣</span> */}
                {/* <input id="deviceId" value={deviceId} onChange={(e) => setDeviceId(e.target.value)} placeholder="Your approved device ID" required />
              </div> */}

              {error && <div className="notice notice-error">{error}</div>}
              <button className="login-submit" type="submit" disabled={loading}>
                {loading ? 'AUTHENTICATING…' : 'SECURE SIGN IN'} <span>↗</span>
              </button>
              <a className="text-button" href={`/reset-password?type=tenant&org=${encodeURIComponent(organisationCode)}&email=${encodeURIComponent(email)}`}>Forgot password?</a>
            </form>}

                          {!pendingMfa && authMode === 'register' && (
  <form className="login-form" onSubmit={handleRegister}>
    <label htmlFor="registerName">Full name</label>
    <div className="input-wrap">
      <span className="input-icon">♙</span>
      <input
        id="registerName"
        value={registerName}
        onChange={(e) => setRegisterName(e.target.value)}
        placeholder="Enter your full name"
        autoComplete="name"
        minLength={2}
        maxLength={150}
        required
      />
    </div>

    <label htmlFor="registerEmail">Work email address</label>
    <div className="input-wrap">
      <span className="input-icon">✉</span>
      <input
        id="registerEmail"
        type="email"
        value={registerEmail}
        onChange={(e) => setRegisterEmail(e.target.value)}
        placeholder="doctor@hospital-demo.test"
        autoComplete="email"
        required
      />
    </div>

    <label htmlFor="registerRole">Requested organisation role</label>
    <div className="input-wrap">
      <span className="input-icon">✳</span>
      <select
        id="registerRole"
        value={registerRole}
        onChange={(e) => setRegisterRole(e.target.value)}
      >
        {registrationRoles.map((role) => <option key={role.key} value={role.key}>{role.display_name}</option>)}
      </select>
    </div>

    
      <label htmlFor="registerPassword">Create password</label>
      <div className="input-wrap">
        <span className="input-icon">⌑</span>
        <input
          id="registerPassword"
          type={showRegisterPassword ? 'text' : 'password'}
          value={registerPassword}
          onChange={(e) => setRegisterPassword(e.target.value)}
          placeholder="At least 8 characters"
          autoComplete="new-password"
          minLength={8}
          maxLength={128}
          required
        />
        <button
          type="button"
          className="show-password"
          onClick={() => setShowRegisterPassword((value) => !value)}
          aria-label={showRegisterPassword ? 'Hide password' : 'Show password'}
        >
          {showRegisterPassword ? 'HIDE' : 'SHOW'}
        </button>
      </div>



    {error && <div className="notice notice-error">{error}</div>}

    <button className="login-submit" type="submit" disabled={loading || registrationRoles.length === 0}>
      {loading ? 'SUBMITTING…' : registrationRoles.length === 0 ? 'ENTER ORGANISATION CODE FIRST' : 'REQUEST ACCOUNT'} <span>↗</span>
    </button>

    <button
      className="text-button"
      type="button"
      onClick={() => {
        setAuthMode('login')
        setError('')
      }}
    >
      Already registered? Sign in
    </button>
  </form>
)}


            {pendingMfa && (
              <form className="login-form" onSubmit={handleMfaVerification}>
                <div className="notice notice-success">
                  Password accepted. Enter the 6-digit code from your authenticator app.
                </div>
                <label htmlFor="mfaCode">Authenticator code</label>
                <div className="input-wrap">
                  <span className="input-icon">✳</span>
                  <input
                    id="mfaCode"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    pattern="[0-9]{6}"
                    value={mfaCode}
                    onChange={(event) =>
                      setMfaCode(event.target.value.replace(/\D/g, '').slice(0, 6))
                    }
                  />
                </div>
                {error && <div className="notice notice-error">{error}</div>}
                <button className="login-submit" type="submit" disabled={loading || mfaCode.length !== 6}>
                  {loading ? 'VERIFYING…' : 'VERIFY MFA'} <span>↗</span>
                </button>
                <button className="text-button" type="button" onClick={() => { setPendingMfa(null); setMfaCode(''); setError('') }}>
                  Back to sign in
                </button>
              </form>
            )}

                        {!pendingMfa && authMode === 'enroll' && (
              <form className="login-form" onSubmit={handleEnrollBrowser}>
                <div className="notice notice-success">
                  Register this browser using your existing approved hospital account.
                </div>

                <label htmlFor="enrollEmail">Account email</label>
                <div className="input-wrap">
                  <input
                    id="enrollEmail"
                    type="email"
                    value={email}
                    onChange={(event) => {
                      setEmail(event.target.value)
                      setOtpRequested(false)
                      setEnrollEmailOtp('')
                    }}
                    autoComplete="username"
                    required
                  />
                </div>

                <label htmlFor="enrollPassword">Account password</label>
                
                <div className="input-wrap">
                  <input
                    id="enrollPassword"
                    type={showEnrollPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(event) => setPassword(event.target.value)}
                    autoComplete="current-password"
                    required
                  />

                  <button
                    type="button"
                    className="show-password"
                    onClick={() => setShowEnrollPassword((current) => !current)}
                    aria-label={showEnrollPassword ? 'Hide password' : 'Show password'}
                  >
                    {showEnrollPassword ? 'Hide' : 'Show'}
                  </button>
                </div>

                <button
                  className="text-button"
                  type="button"
                  onClick={handleRequestEnrollmentOtp}
                  disabled={loading || !email.trim() || !password}
                >
                  {loading ? 'SENDING…' : otpRequested ? 'Resend email code' : 'Send email verification code'}
                </button>

                {otpRequested && (
                  <>
                    <label htmlFor="enrollEmailOtp">Email verification code</label>
                    <div className="input-wrap">
                      <input
                        id="enrollEmailOtp"
                        type="text"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        maxLength={6}
                        pattern="[0-9]{6}"
                        value={enrollEmailOtp}
                        onChange={(event) =>
                          setEnrollEmailOtp(
                            event.target.value.replace(/\D/g, '').slice(0, 6)
                          )
                        }
                        placeholder="Enter 6-digit email code"
                        required
                      />
                    </div>
                  </>
                )}

                <label htmlFor="deviceName">Browser device name</label>
                <div className="input-wrap">
                  <input
                    id="deviceName"
                    value={deviceName}
                    onChange={(event) => setDeviceName(event.target.value)}
                    minLength={2}
                    maxLength={150}
                    required
                  />
                </div>

                <label htmlFor="enrollMfa">Authenticator code (if enabled)</label>
                <div className="input-wrap">
                  <input
                    id="enrollMfa"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    maxLength={6}
                    pattern="[0-9]{6}"
                    value={enrollMfaCode}
                    onChange={(event) =>
                      setEnrollMfaCode(event.target.value.replace(/\D/g, '').slice(0, 6))
                    }
                    placeholder="6-digit code"
                  />
                </div>

                {error && <div className="notice notice-error">{error}</div>}

                <button
                  className="login-submit"
                  type="submit"
                  disabled={loading || !otpRequested || enrollEmailOtp.length !== 6}
                >
                  {loading ? 'REGISTERING DEVICE…' : 'REGISTER THIS BROWSER'} <span>↗</span>
                </button>

                <button
                  className="text-button"
                  type="button"
                  onClick={() => {
                    setAuthMode('login')
                    setError('')
                    setOtpRequested(false)
                    setEnrollEmailOtp('')
                  }}
                >
                  Back to sign in
                </button>
              </form>
            )}

{!pendingMfa && authMode === 'login' && (
  <div className="auth-switch">
    {message && <div className="notice notice-success">{message}</div>}
    <p>New browser or new to this hospital workspace?</p>
    <button
  className="text-button"
  type="button"
  onClick={() => {
    setAuthMode('enroll')
    setError('')
    setMessage('')
  }}
>
  Register this browser →
</button>
    <p className="text-button" style={{ marginTop: 12 }}><a href="/apply-organisation">Apply for an organisation</a> · <a href="/platform-admin">Platform admin</a></p>
    <button
      className="text-button"
      type="button"
      onClick={() => {
        setAuthMode('register')
        setError('')
        setMessage('')
      }}
    >
      Register as Doctor or Nurse →
    </button>
  </div>
)}
            <div className="login-foot">
              <span className={health === 'Online' ? 'status-dot' : 'status-dot status-off'} />
              Gateway {health}
              <span className="login-foot-right">Protected by AdaptiveTrust</span>
            </div>
          </div>
        </section>
        <div className="login-bottom">IDENTITY · DEVICE · CONTEXT · CONTINUOUS TRUST</div>
      </main>
    )
  }

  return (
    <div className="command-app">
      <aside className={`command-sidebar ${sidebarOpen ? 'sidebar-open' : ''}`}>
        <div className="sidebar-brand">
          <span className="brand-mark"><span /></span>
          <div><strong>ADAPTIVE<span className="brand-light">TRUST</span></strong><small>SECURITY GATEWAY</small></div>
        </div>

        <div className="nav-caption">WORKSPACE</div>
        
        <nav className="side-nav">
          <button className={activeSection === 'overview' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('overview')}>
            <span>▦</span> Overview
          </button>

          <button className={activeSection === 'events' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('events')}>
            <span>⌁</span> Security events
          </button>

          <button className={activeSection === 'devices' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('devices')}>
            <span>▣</span> Device control <b>{pendingDevices || ''}</b>
          </button>

        <button
          className={activeSection === 'user-approvals' ? 'nav-item selected' : 'nav-item'}
          onClick={() => navigate('user-approvals')}
          >
          <span>♙</span> User approvals <b>{pendingUsers.length || ''}</b>
        </button>
          <button className={activeSection === 'sessions' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('sessions')}>
            <span>◷</span> Sessions
          </button>

          <button
            className={activeSection === 'intelligence' ? 'nav-item selected' : 'nav-item'}
            onClick={() => navigate('intelligence')}
          >
            <span>✳</span> Security intelligence
          </button>

          <button
            className={activeSection === 'global-map' ? 'nav-item selected' : 'nav-item'}
            onClick={() => navigate('global-map')}
          >
            <span>◎</span> Global location map
          </button>

          <button
            className={activeSection === 'locations' ? 'nav-item selected' : 'nav-item'}
            onClick={() => navigate('locations')}
          >
            <span>⌖</span> Location management
          </button>

          <button
            className={activeSection === 'policies' ? 'nav-item selected' : 'nav-item'}
            onClick={() => navigate('policies')}
          >
            <span>⚙</span> Security policies
          </button>
          <button className={activeSection === 'roles' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('roles')}><span>♧</span> Role management</button>
          <button className={activeSection === 'org-settings' ? 'nav-item selected' : 'nav-item'} onClick={() => navigate('org-settings')}><span>⚙</span> Organisation settings</button>
          <button
            className={activeSection === 'simulator' ? 'nav-item selected' : 'nav-item'}
            onClick={() => navigate('simulator')}
          >
            <span>⇄</span> System simulator
          </button>
        </nav>

        <div className="sidebar-spacer" />
        <div className="sidebar-protection">
          <div className="protection-icon">✳</div>
          <strong>Adaptive protection</strong>
          <p>Every request is continuously evaluated.</p>
          <div className="protection-line"><span /></div>
          <small>ZERO-TRUST ACTIVE</small>
        </div>
        <div className="sidebar-user">
          <div className="avatar">{(user.full_name || user.name || user.email || 'A').charAt(0).toUpperCase()}</div>
          <div className="sidebar-user-info"><strong>{user.full_name || user.name || 'Administrator'}</strong><span>Administrator</span></div>
          <button className="user-logout" onClick={handleLogout} title="Sign out">↗</button>
        </div>
      </aside>

      {sidebarOpen && <button className="mobile-backdrop" onClick={() => setSidebarOpen(false)} aria-label="Close navigation" />}

      <main className="command-main">
        <header className="command-topbar">
          <div className="topbar-left">
            <button className="mobile-menu" onClick={() => setSidebarOpen(true)} aria-label="Open navigation">☰</button>
            <div><div className="breadcrumb">WORKSPACE <span>/</span> SECURITY</div><h1>Security overview</h1></div>
          </div>
          <div className="topbar-actions">
            <div className="gateway-pill"><span className={health === 'Online' ? 'status-dot' : 'status-dot status-off'} /> GATEWAY {health.toUpperCase()}</div>
            <ThemeToggle theme={theme} onToggle={toggleTheme} />
            <button className="icon-action" onClick={refreshDashboard} disabled={loading} title="Refresh dashboard">⟳</button>
            <div className="topbar-profile"><div className="avatar">{(user.full_name || user.name || user.email || 'A').charAt(0).toUpperCase()}</div><div><strong>{user.full_name || user.name || 'Admin'}</strong><span>Administrator</span></div></div>
            <button className="signout-button" onClick={handleLogout}>Sign out</button>
          </div>
        </header>

        <div className="dashboard-content">
          {(error || message) && <div className={error ? 'notice notice-error' : 'notice notice-success'}>{error || message}<button onClick={() => { setError(''); setMessage('') }}>×</button></div>}

          <section className="welcome-row" id="overview">
            <div><div className="eyebrow"><span className="live-dot" /> LIVE SECURITY INTELLIGENCE</div><h2>Command centre<span className="green-period">.</span></h2><p>Monitor identities, devices and access activity across your environment.</p></div>
            <div className="welcome-meta">
            <span>ORGANISATION</span>
            <strong>{organisationName}</strong>
            <small>ORG · {shortId(organisationId)}</small>
          </div>
          </section>

          <section className="metrics-grid">
            <MetricCard icon="◉" label="ACTIVE SESSIONS" value={activeSessions} note="Currently authenticated" />
            <MetricCard icon="▣" label="REGISTERED DEVICES" value={totalDevices} note={`${activeDevices} trusted devices`} tone="blue" />
            <MetricCard icon="⌁" label="RESTRICTED / DENIED" value={deniedEvents} note="Security decisions · 24 hours" tone="orange" />
            <MetricCard icon="✳" label="PENDING DEVICES" value={pendingDevices} note="Awaiting administrator review" tone="purple" />
          </section>

          <section className="visual-grid">
            <article className="surface risk-panel">
              <div className="surface-heading"><div><span className="eyebrow">RISK INTELLIGENCE</span><h3>Risk signal monitor</h3></div><span className="live-tag"><i /> LIVE</span></div>
              <div className="risk-content">
                <div className="risk-gauge-wrap">
                  <div className="risk-gauge" style={{ '--risk': `${averageRisk ?? 0}%` }}><div className="gauge-inner"><strong>{averageRisk === null ? '—' : averageRisk}</strong><span>AVG RISK</span></div></div>
                  <div className={`risk-caption ${averageRisk === null ? '' : getRiskTone(averageRisk)}`}>{averageRisk === null ? 'No scored events' : averageRisk >= 70 ? 'Elevated risk' : averageRisk >= 35 ? 'Moderate risk' : 'Low risk'}</div>
                </div>
                <div className="risk-legend">
                  <div><span className="legend-dot low" /><div><strong>Low risk</strong><small>0–34 score</small></div><b>{riskEvents.filter((e) => Number(e.risk_score) < 35).length}</b></div>
                  <div><span className="legend-dot medium" /><div><strong>Moderate risk</strong><small>35–69 score</small></div><b>{riskEvents.filter((e) => Number(e.risk_score) >= 35 && Number(e.risk_score) < 70).length}</b></div>
                  <div><span className="legend-dot high" /><div><strong>High risk</strong><small>70–100 score</small></div><b>{riskEvents.filter((e) => Number(e.risk_score) >= 70).length}</b></div>
                </div>
              </div>
              <div className="panel-footnote">Calculated from returned security events with risk scores.</div>
            </article>

            <article className="surface activity-panel">
              <div className="surface-heading"><div><span className="eyebrow">EVENT TELEMETRY</span><h3>Recent risk activity</h3></div><span className="subtle-count">{eventBars.length} SCORED EVENTS</span></div>
              {eventBars.length ? (
                <div className="bar-chart">
                  {eventBars.map((item) => <div className="bar-column" key={`${item.label}-${item.type}`} title={`${item.type}: risk ${item.score}`}><div className="bar-track"><span className={`bar-fill ${getRiskTone(item.score)}`} style={{ height: `${Math.max(item.score, 5)}%` }} /></div><small>{item.label}</small></div>)}
                </div>
              ) : (
                <div className="empty-chart"><span>⌁</span><strong>Waiting for risk telemetry</strong><small>Risk chart appears when scored events are available.</small></div>
              )}
              <div className="chart-scale"><span>0 · LOW</span><span>100 · HIGH</span></div>
            </article>
          </section>

          <section className="lower-grid">
            <article className="surface event-panel" id="events">
              <div className="surface-heading"><div><span className="eyebrow">THREAT ACTIVITY</span><h3>Security event stream</h3></div><button className="text-button" onClick={() => navigate('events')}>View section ↓</button></div>
              <div className="event-toolbar">
                <input value={searchTerm} onChange={(e) => setSearchTerm(e.target.value)} placeholder="Search event or decision…" />
                <select value={eventFilter} onChange={(e) => setEventFilter(e.target.value)}><option value="all">All events</option><option value="denied">Restricted / denied</option><option value="allowed">Allowed / monitored</option></select>
              </div>
              {filteredEvents.length ? (
                <div className="event-list">
                  {filteredEvents.slice(0, 6).map((item, index) => {
                    const score = Number(item.risk_score)
                    const tone = Number.isFinite(score) ? getRiskTone(score) : 'neutral'
                    return <div className="event-row" key={item.id || `${item.event_type}-${index}`}><span className={`event-symbol ${tone}`}>⌁</span><div className="event-copy"><strong>{item.event_type || 'Security event'}</strong><small>{item.decision || 'Decision unavailable'} · {formatDate(item.created_at || item.timestamp)}</small></div><span className={`risk-chip ${tone}`}>{Number.isFinite(score) ? `RISK ${score}` : 'NO SCORE'}</span></div>
                  })}
                </div>
              ) : <div className="empty-state">No matching security events returned by the API.</div>}
            </article>

            <article className="surface device-summary" id="devices">
              <div className="surface-heading"><div><span className="eyebrow">TRUSTED ENDPOINTS</span><h3>Device health</h3></div><span className="device-total">{devices.length} TOTAL</span></div>
              <div className="device-ring-row">
                <div className="device-ring" style={{ '--active': `${devices.length ? (activeDevices / devices.length) * 100 : 0}%` }}><div><strong>{activeDevices}</strong><small>ACTIVE</small></div></div>
                <div className="device-breakdown"><div><span className="legend-dot low" />Trusted <b>{activeDevices}</b></div><div><span className="legend-dot medium" />Pending <b>{pendingDevices}</b></div><div><span className="legend-dot high" />Revoked <b>{devices.filter((d) => d.status === 'revoked').length}</b></div></div>
              </div>
              <div className="panel-footnote">Device trust is controlled by administrator approval and revocation.</div>
            </article>
          </section>

          <section className="surface table-surface" id="devices-table">
            <div className="surface-heading"><div><span className="eyebrow">ENDPOINT GOVERNANCE</span><h3>Device management</h3></div><span className="subtle-count">{devices.length} REGISTERED</span></div>
            <div className="table-scroll"><table className="data-table"><thead><tr><th>DEVICE</th><th>TYPE</th><th>STATUS</th><th>LAST SEEN</th><th>ACTION</th></tr></thead><tbody>
              {devices.map((device) => <tr key={device.device_id}><td><div className="table-device"><span className="device-icon">▣</span><div><strong>{device.device_name || 'Unnamed device'}</strong><small>{shortId(device.device_id)}</small></div></div></td><td>{device.device_type || '—'}</td><td><span className={`status-badge ${device.status}`}>{device.status}</span></td><td>{formatDate(device.last_seen)}</td><td><div className="table-actions">{device.status === 'pending' && <button className="approve-button" onClick={() => handleApproveDevice(device.device_id)}>Approve</button>}{device.status !== 'revoked' && <button className="revoke-button" onClick={() => handleRevokeDevice(device.device_id)}>Revoke</button>}</div></td></tr>)}
              {devices.length === 0 && <tr><td colSpan="5" className="table-empty">No devices returned.</td></tr>}
            </tbody></table></div>
          </section>
          <section className="surface table-surface" id="user-approvals">
  <div className="surface-heading">
    <div>
      <span className="eyebrow">ACCOUNT GOVERNANCE</span>
      <h3>Pending user approvals</h3>
    </div>
    <span className="subtle-count">
      {pendingUsers.length} WAITING
    </span>
  </div>

  <div className="table-scroll">
    <table className="data-table">
      <thead>
        <tr>
          <th>USER</th>
          <th>EMAIL</th>
          <th>ROLE</th>
          <th>STATUS</th>
          <th>ACTION</th>
        </tr>
      </thead>
      <tbody>
                {/* Each card shows one user who is waiting for organisation approval. */}
{pendingUsers.map((pendingUser) => {
          const id = pendingUser.user_id || pendingUser.id

          return (
            <tr key={id}>
              <td>
                <strong>
                  {pendingUser.full_name || pendingUser.name || 'New user'}
                </strong>
              </td>
              <td>{pendingUser.email}</td>
              <td>
                <span className="status-badge pending">
                  {pendingUser.role}
                </span>
              </td>
              <td>
                <span className="status-badge pending">
                  Awaiting approval
                </span>
              </td>
              <td>
                <button
                  className="approve-button"
                  onClick={() => handleApproveUser(id)}
                  disabled={!id}
                >
                  Approve account
                </button>
                <button
                  className="revoke-button"
                  onClick={() => handleRejectUser(id)}
                  disabled={!id}
                >
                  Reject request
                </button>
              </td>
            </tr>
          )
        })}

        {pendingUsers.length === 0 && (
          <tr>
            <td colSpan="5" className="table-empty">
              No user accounts are waiting for approval.
            </td>
          </tr>
        )}
      </tbody>
    </table>
  </div>
</section>

          <section className="surface table-surface" id="sessions">
            <div className="surface-heading"><div><span className="eyebrow">IDENTITY CONTINUITY</span><h3>My active sessions</h3></div><span className="subtle-count">{sessions.length} SESSIONS</span></div>
            <div className="table-scroll"><table className="data-table"><thead><tr><th>SESSION</th><th>STATUS</th><th>CREATED</th><th>EXPIRES</th><th>ACTION</th></tr></thead><tbody>
              {sessions.map((session) => <tr key={session.session_id}><td><strong className="mono">{shortId(session.session_id)}</strong></td><td><span className={`status-badge ${session.status}`}>{session.status}</span></td><td>{formatDate(session.created_at)}</td><td>{formatDate(session.expires_at)}</td><td>{session.status === 'active' ? <button className="revoke-button" onClick={() => handleRevokeSession(session.session_id)}>Revoke session</button> : <span className="muted">—</span>}</td></tr>)}
              {sessions.length === 0 && <tr><td colSpan="5" className="table-empty">No sessions returned.</td></tr>}
            </tbody></table></div>
          </section>

          <section id="intelligence">
            <SecurityIntelligence
              organisationId={organisationId}
              token={token}
            />
          </section>

          <section id="global-map">
            <GlobalLocationMap
              theme={theme}
              organisationId={organisationId}
              token={token}
            />
          </section>

          <section id="locations">
            <LocationManagement
              organisationId={organisationId}
              token={token}
            />
          </section>

          <section id="policies">
            <PolicySettings
              organisationId={organisationId}
              token={token}
            />
          </section>

          <section id="roles"><RoleManagement organisationId={organisationId} token={token} /></section>
          <section id="org-settings"><OrganisationSettings organisationId={organisationId} token={token} /></section>
          <section id="simulator">
            <SystemSimulator organisationId={organisationId} token={token} />
          </section>

          <footer className="command-footer"><span>ADAPTIVETRUST <b>●</b> ZERO-TRUST SECURITY</span><span>{loading ? 'SYNCING SECURITY DATA…' : 'SYSTEM MONITORING ACTIVE'}</span><span>HOSPITAL DEMO ENVIRONMENT</span></footer>
        </div>
      </main>
    </div>
  )

}
export default App
