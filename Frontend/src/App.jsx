import { useEffect, useState } from 'react'
import './App.css'
import {
  login,
  getHealth,
  getDashboardSummary,
  getDashboardEvents,
} from './services/api'

const ORGANISATION_ID = '708f1b96-d336-40d9-b30c-d66ca9396552'

function App() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [deviceId, setDeviceId] = useState('')
  const [token, setToken] = useState('')
  const [user, setUser] = useState(null)

  const [summary, setSummary] = useState(null)
  const [events, setEvents] = useState([])
  const [health, setHealth] = useState('Checking')

  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function handleLogin(event) {
    event.preventDefault()
    setLoading(true)
    setError('')

    try {
      const result = await login({
        organisation_id: ORGANISATION_ID,
        email,
        password,
        device_id: deviceId,
      })

      if (result.user?.role !== 'admin') {
        throw new Error('An admin account is required for this dashboard.')
      }

      setToken(result.session?.session_token || result.session_token)
      setUser(result.user)
      setPassword('')
    } catch (err) {
      setError(err.message)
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
    if (!token) return

    let cancelled = false

    async function loadDashboard() {
      try {
        setLoading(true)
        setError('')

        const [summaryData, eventData] = await Promise.all([
          getDashboardSummary(ORGANISATION_ID, token),
          getDashboardEvents(ORGANISATION_ID, token),
        ])

        if (cancelled) return

        setSummary(summaryData)
        setEvents(Array.isArray(eventData) ? eventData : eventData.events || [])
      } catch (err) {
        if (!cancelled) setError(err.message)
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    loadDashboard()

    return () => {
      cancelled = true
    }
  }, [token])

  async function refreshDashboard() {
    if (!token) return

    try {
      setLoading(true)
      setError('')

      const [summaryData, eventData] = await Promise.all([
        getDashboardSummary(ORGANISATION_ID, token),
        getDashboardEvents(ORGANISATION_ID, token),
      ])

      setSummary(summaryData)
      setEvents(Array.isArray(eventData) ? eventData : eventData.events || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  function handleLogout() {
    setToken('')
    setUser(null)
    setSummary(null)
    setEvents([])
    setError('')
  }

  if (!user) {
    return (
      <main className="login-page">
        <form className="login-card" onSubmit={handleLogin}>
          <h1>AdaptiveTrust</h1>
          <p>Administrator Login</p>

          <label>Email</label>
          <input
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            required
          />

          <label>Password</label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />

          <label>Registered Device ID</label>
          <input
            value={deviceId}
            onChange={(e) => setDeviceId(e.target.value)}
            placeholder="Enter your approved device ID"
            required
          />

          {error && <p className="error">{error}</p>}

          <button type="submit" disabled={loading}>
            {loading ? 'Signing in...' : 'Sign in'}
          </button>
        </form>
      </main>
    )
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <h2>AdaptiveTrust</h2>
        <p className="subtitle">Zero-Trust Security</p>

        <nav>
          <a className="active" href="#overview">Overview</a>
          <a href="#sessions">Sessions</a>
          <a href="#devices">Devices</a>
          <a href="#alerts">Security Alerts</a>
        </nav>

        <div className="sidebar-bottom">
          <p>Security Gateway</p>
          <span className={health === 'Online' ? 'online' : 'blocked'}>
            ● System {health}
          </span>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <h1>Security Overview</h1>
            <p>Monitor access, devices and security activity.</p>
          </div>
          <div className="admin">
            {user.name || user.email}
            <button className="logout" onClick={refreshDashboard}>
              Refresh
            </button>
            <button className="logout" onClick={handleLogout}>
              Logout
            </button>
          </div>
        </header>

        {error && <p className="error">{error}</p>}
        {loading && <p>Loading dashboard...</p>}

        <section className="stats" id="overview">
          <div className="stat-card">
            <p>Active Sessions</p>
            <h2>{summary?.sessions?.active ?? '--'}</h2>
            <span>Currently active</span>
          </div>

          <div className="stat-card">
            <p>Registered Devices</p>
            <h2>{summary?.devices?.total ?? '--'}</h2>
            <span>{summary?.devices?.active ?? '--'} trusted devices</span>
          </div>

          <div className="stat-card">
            <p>Risk Alerts</p>
            <h2>{summary?.security_events_last_24_hours?.restricted_or_denied ?? '--'}</h2>
            <span>Restricted or denied in 24 hours</span>
          </div>

          <div className="stat-card">
            <p>Gateway Status</p>
            <h2 className={health === 'Online' ? 'online' : 'blocked'}>
              {health}
            </h2>
            <span>Backend health</span>
          </div>
        </section>

        <section className="content-grid">
          <div className="panel" id="sessions">
            <h2>Session Summary</h2>
            <p>Active: {summary?.sessions?.active ?? '--'}</p>
            <p>Expired: {summary?.sessions?.expired ?? '--'}</p>
            <p>Revoked: {summary?.sessions?.revoked ?? '--'}</p>
          </div>

          <div className="panel" id="alerts">
            <h2>Recent Security Events</h2>
            {events.length === 0 ? (
              <p>No security events available.</p>
            ) : (
              events.slice(0, 5).map((item, index) => (
                <div className="alert" key={item.id || index}>
                  <strong>{item.event_type || 'Security event'}</strong>
                  <p>
                    Decision: {item.decision || 'Unknown'} ·
                    Risk: {item.risk_score ?? 'N/A'}
                  </p>
                </div>
              ))
            )}
          </div>
        </section>

        <section className="panel devices" id="devices">
          <h2>Device Security</h2>
          <p>Registered devices: {summary?.devices?.total ?? '--'}</p>
          <p>Pending approval: {summary?.devices?.pending ?? '--'}</p>
          <p>Revoked: {summary?.devices?.revoked ?? '--'}</p>
          <span className="online">Gateway monitoring enabled</span>
        </section>

        <footer>AdaptiveTrust · Live Security Dashboard</footer>
      </main>
    </div>
  )
}

export default App
