
import { useEffect, useState } from 'react'
import './App.css'

import {
  login,
  getHealth,
  getDashboardSummary,
  getDashboardEvents,
  getDevices,
  approveDevice,
  revokeDevice,
  getMySessions,
  revokeSession,
} from './services/api'

const ORGANISATION_ID = '708f1b96-d336-40d9-b30c-d66ca9396552'

function formatDate(value) {
  if (!value) return 'N/A'

  const date = new Date(value)

  if (Number.isNaN(date.getTime())) return 'N/A'

  return date.toLocaleString()
}

function App() {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [deviceId, setDeviceId] = useState('')

  const [token, setToken] = useState('')
  const [currentSessionId, setCurrentSessionId] = useState('')
  const [user, setUser] = useState(null)

  const [summary, setSummary] = useState(null)
  const [events, setEvents] = useState([])
  const [devices, setDevices] = useState([])
  const [sessions, setSessions] = useState([])

  const [health, setHealth] = useState('Checking')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  async function handleLogin(event) {
    event.preventDefault()
    setLoading(true)
    setError('')
    setMessage('')

    try {
      const result = await login({
        organisation_id: ORGANISATION_ID,
        email,
        password,
        device_id: deviceId,
      })

      if (result.user?.role !== 'admin') {
        throw new Error(
          'An admin account is required for this dashboard.'
        )
      }

      const sessionToken =
        result.session?.session_token || result.session_token

      if (!sessionToken) {
        throw new Error('Login succeeded, but no session token was returned.')
      }

      setCurrentSessionId(
        result.session?.session_id || result.session_id || ''
      )

      setToken(sessionToken)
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
      setLoading(true)
      setError('')

      try {
        const [
          summaryData,
          eventData,
          deviceData,
          sessionData,
        ] = await Promise.all([
          getDashboardSummary(ORGANISATION_ID, token),
          getDashboardEvents(ORGANISATION_ID, token),
          getDevices(ORGANISATION_ID, token),
          getMySessions(token),
        ])

        if (cancelled) return

        setSummary(summaryData)
        setEvents(
          Array.isArray(eventData)
            ? eventData
            : eventData.events || []
        )
        setDevices(
          Array.isArray(deviceData)
            ? deviceData
            : deviceData.devices || []
        )
        setSessions(
          Array.isArray(sessionData)
            ? sessionData
            : sessionData.sessions || []
        )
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

    setLoading(true)
    setError('')
    setMessage('')

    try {
      const [
        summaryData,
        eventData,
        deviceData,
        sessionData,
      ] = await Promise.all([
        getDashboardSummary(ORGANISATION_ID, token),
        getDashboardEvents(ORGANISATION_ID, token),
        getDevices(ORGANISATION_ID, token),
        getMySessions(token),
      ])

      setSummary(summaryData)
      setEvents(
        Array.isArray(eventData)
          ? eventData
          : eventData.events || []
      )
      setDevices(
        Array.isArray(deviceData)
          ? deviceData
          : deviceData.devices || []
      )
      setSessions(
        Array.isArray(sessionData)
          ? sessionData
          : sessionData.sessions || []
      )

      setMessage('Dashboard refreshed successfully.')
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  async function handleApproveDevice(id) {
    setError('')
    setMessage('')

    try {
      await approveDevice(ORGANISATION_ID, id, token)
      setMessage('Device approved successfully.')
      await refreshDashboard()
    } catch (err) {
      setError(err.message)
    }
  }

  async function handleRevokeDevice(id) {
    const confirmed = window.confirm(
      'Are you sure you want to revoke this device?'
    )

    if (!confirmed) return

    setError('')
    setMessage('')

    try {
      await revokeDevice(ORGANISATION_ID, id, token)
      setMessage('Device revocation request completed.')
      await refreshDashboard()
    } catch (err) {
      setError(err.message)
    }
  }

  async function handleRevokeSession(id) {
    const confirmed = window.confirm(
      'Are you sure you want to revoke this session?'
    )

    if (!confirmed) return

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
      setError(err.message)
    }
  }

  function handleLogout() {
    setToken('')
    setCurrentSessionId('')
    setUser(null)

    setSummary(null)
    setEvents([])
    setDevices([])
    setSessions([])

    setPassword('')
    setError('')
    setMessage('')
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

            <button
              className="logout"
              onClick={refreshDashboard}
              disabled={loading}
            >
              Refresh
            </button>

            <button className="logout" onClick={handleLogout}>
              Logout
            </button>
          </div>
        </header>

        {error && <p className="error">{error}</p>}
        {message && <p>{message}</p>}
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
            <span>
              {summary?.devices?.active ?? '--'} trusted devices
            </span>
          </div>

          <div className="stat-card">
            <p>Risk Alerts</p>
            <h2>
              {summary?.security_events_last_24_hours
                ?.restricted_or_denied ?? '--'}
            </h2>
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
                  <strong>
                    {item.event_type || 'Security event'}
                  </strong>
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
          <h2>Device Management</h2>

          <p>Total devices: {devices.length}</p>

          {devices.length === 0 ? (
            <p>No registered devices found.</p>
          ) : (
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>Device</th>
                    <th>Type</th>
                    <th>Status</th>
                    <th>Last Seen</th>
                    <th>Actions</th>
                  </tr>
                </thead>

                <tbody>
                  {devices.map((device) => (
                    <tr key={device.device_id}>
                      <td>{device.device_name}</td>
                      <td>{device.device_type}</td>
                      <td>{device.status}</td>
                      <td>{formatDate(device.last_seen)}</td>
                      <td>
                        {device.status === 'pending' && (
                          <button
                            onClick={() =>
                              handleApproveDevice(device.device_id)
                            }
                          >
                            Approve
                          </button>
                        )}

                        {device.status !== 'revoked' && (
                          <button
                            onClick={() =>
                              handleRevokeDevice(device.device_id)
                            }
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel">
          <h2>My Sessions</h2>

          {sessions.length === 0 ? (
            <p>No sessions found.</p>
          ) : (
            <div className="table-container">
              <table>
                <thead>
                  <tr>
                    <th>Session ID</th>
                    <th>Status</th>
                    <th>Created</th>
                    <th>Expires</th>
                    <th>Actions</th>
                  </tr>
                </thead>

                <tbody>
                  {sessions.map((session) => (
                    <tr key={session.session_id}>
                      <td>{session.session_id}</td>
                      <td>{session.status}</td>
                      <td>{formatDate(session.created_at)}</td>
                      <td>{formatDate(session.expires_at)}</td>
                      <td>
                        {session.status === 'active' && (
                          <button
                            onClick={() =>
                              handleRevokeSession(session.session_id)
                            }
                          >
                            Revoke Session
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <footer>AdaptiveTrust · Live Security Dashboard</footer>
      </main>
    </div>
  )
}

export default App
