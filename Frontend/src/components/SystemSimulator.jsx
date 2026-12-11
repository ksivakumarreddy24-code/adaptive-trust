
import { useEffect, useMemo, useState } from 'react'
import { AnimatePresence, motion } from 'motion/react'
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  MarkerType,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import './SystemSimulator.css'
import {
  getHealth,
  getDatabaseHealth,
  getSecurityAlerts,
  getSecurityEvents,
} from '../services/api'

const scenarios = {
  normal: {
    label: 'Login — MFA not required',
    steps: [
      {
        node: 'frontend',
        title: 'User submits login form',
        file: 'src/App.jsx',
        fn: 'handleLogin(event)',
        method: 'USER ACTION',
        request: 'Email + password + device ID',
        database: 'No database operation in React.',
        response: 'Login form values are passed to login().',
        direction: 'REQUEST',
      },
      {
        node: 'client',
        title: 'Frontend API request created',
        file: 'src/services/api.js',
        fn: 'login() → apiRequest()',
        method: 'POST /api/auth/login',
        request: '{ organisation_id, email, password, device_id }',
        database: 'No database connection from the browser.',
        response: 'fetch() sends a JSON HTTP request.',
        direction: 'REQUEST',
      },
      {
        node: 'proxy',
        title: 'Vite forwards the request',
        file: 'vite.config.js',
        fn: 'server.proxy["/api"]',
        method: 'POST /auth/login',
        request: 'Browser path: /api/auth/login',
        database: 'No database operation.',
        response: 'Vite removes /api and forwards to 127.0.0.1:8000.',
        direction: 'REQUEST',
      },
      {
        node: 'backend',
        title: 'FastAPI receives login',
        file: 'Backend/main.py',
        fn: 'login(data, request)',
        method: 'POST /auth/login',
        request: 'FastAPI validates the LoginRequest body.',
        database: 'Opens a PostgreSQL connection.',
        response: 'Login route begins processing.',
        direction: 'REQUEST',
      },
      {
        node: 'database',
        title: 'Rate limit and user lookup',
        file: 'Backend/main.py / Backend/database.py',
        fn: 'check_login_rate_limit() → authenticate_user()',
        method: 'SQL READ',
        request: 'Organisation + email + client IP',
        database: 'Checks login attempts and retrieves the matching user. Password hash is verified by the authentication logic.',
        response: 'Illustrative result: credentials valid.',
        direction: 'DATABASE',
      },
      {
        node: 'policy',
        title: 'Organisation policy and MFA check',
        file: 'Backend/main.py',
        fn: 'get_organisation_policy() / is_mfa_enabled()',
        method: 'SQL READ',
        request: 'Authenticated user and organisation ID',
        database: 'Reads organisation security policy and user MFA status.',
        response: 'Illustrative result: MFA is not required.',
        direction: 'INTERNAL',
      },
      {
        node: 'session',
        title: 'Validate device and create session',
        file: 'Backend/database.py',
        fn: 'create_session()',
        method: 'SQL TRANSACTION',
        request: 'User ID + organisation ID + device ID',
        database: 'Locks user and device rows, validates device status, revokes previous active sessions, inserts the new session with a token hash and expiry.',
        response: 'New session ID, expiry and session token are returned.',
        direction: 'DATABASE',
      },
      {
        node: 'backend',
        title: 'FastAPI builds success response',
        file: 'Backend/main.py',
        fn: 'login() return',
        method: 'HTTP 200',
        request: 'Session creation result',
        database: 'Database transaction has completed.',
        response: '{ message: "Login successful", user, session_token, session_id, expires_at }',
        direction: 'RESPONSE',
      },
      {
        node: 'client',
        title: 'Frontend parses the response',
        file: 'src/services/api.js',
        fn: 'apiRequest()',
        method: 'HTTP response',
        request: 'Response travels through Vite proxy.',
        database: 'No database operation.',
        response: 'JSON data is returned to handleLogin().',
        direction: 'RESPONSE',
      },
      {
        node: 'frontend',
        title: 'React updates authenticated state',
        file: 'src/App.jsx',
        fn: 'handleLogin()',
        method: 'UI STATE UPDATE',
        request: 'Session token + user details',
        database: 'No database operation.',
        response: 'React stores session state and displays the authenticated dashboard.',
        direction: 'RESPONSE',
      },
    ],
  },
  mfa: {
    label: 'Login — MFA required',
    steps: [
      { node: 'frontend', title: 'User submits login form', file: 'src/App.jsx', fn: 'handleLogin(event)', method: 'USER ACTION', request: 'Email + password + device ID', database: 'No browser database access.', response: 'Calls login().', direction: 'REQUEST' },
      { node: 'client', title: 'Frontend creates HTTP request', file: 'src/services/api.js', fn: 'login() → apiRequest()', method: 'POST /api/auth/login', request: '{ organisation_id, email, password, device_id }', database: 'No database operation.', response: 'JSON request sent.', direction: 'REQUEST' },
      { node: 'proxy', title: 'Vite forwards request', file: 'vite.config.js', fn: 'server.proxy', method: 'POST /auth/login', request: '/api/auth/login', database: 'No database operation.', response: 'Forwards to FastAPI on port 8000.', direction: 'REQUEST' },
      { node: 'backend', title: 'FastAPI validates credentials', file: 'Backend/main.py', fn: 'login(data, request)', method: 'POST /auth/login', request: 'LoginRequest body', database: 'Opens PostgreSQL connection and checks rate limits.', response: 'Authentication route executes.', direction: 'REQUEST' },
      { node: 'database', title: 'User and policy checks', file: 'Backend/main.py', fn: 'authenticate_user() / get_organisation_policy()', method: 'SQL READ', request: 'Organisation + email + password', database: 'Checks user credentials, organisation policy and MFA status.', response: 'Illustrative result: valid user; MFA required.', direction: 'DATABASE' },
      { node: 'challenge', title: 'Create MFA challenge', file: 'Backend/main.py / Backend/mfa/service.py', fn: 'create_login_challenge()', method: 'SQL WRITE', request: 'Authenticated user + MFA requirement', database: 'Creates a login challenge and stores its verification state.', response: 'Challenge details returned; no authenticated session token yet.', direction: 'DATABASE' },
      { node: 'frontend', title: 'Frontend displays MFA form', file: 'src/App.jsx', fn: 'setPendingMfa() → MFA form', method: 'UI STATE UPDATE', request: 'MFA challenge response', database: 'No database operation.', response: 'User sees the authenticator code input.', direction: 'RESPONSE' },
      { node: 'client', title: 'User submits authenticator code', file: 'src/App.jsx / src/services/api.js', fn: 'handleMfaVerification() → verifyMfaLogin()', method: 'POST /api/auth/mfa/verify', request: '{ challenge_id, challenge_token, code }', database: 'No browser database operation.', response: 'Verification request sent to backend.', direction: 'REQUEST' },
      { node: 'backend', title: 'Backend verifies MFA challenge', file: 'Backend/main.py', fn: 'verify_login_challenge()', method: 'POST /auth/mfa/verify', request: 'Challenge ID + challenge token + code', database: 'Checks challenge validity, expiry, usage and authenticator code.', response: 'Illustrative result: challenge verified.', direction: 'REQUEST' },
      { node: 'session', title: 'Create authenticated session', file: 'Backend/database.py', fn: 'create_session()', method: 'SQL TRANSACTION', request: 'Verified user + device', database: 'Validates user and device, revokes previous active sessions and inserts a new session.', response: 'Session ID, expiry and token returned.', direction: 'DATABASE' },
      { node: 'frontend', title: 'Dashboard becomes available', file: 'src/App.jsx', fn: 'handleMfaVerification()', method: 'UI STATE UPDATE', request: 'Verified session response', database: 'No database operation.', response: 'React stores session state and displays the dashboard.', direction: 'RESPONSE' },
    ],
  },
  registration: {
    label: 'Device registration — admin approval',
    steps: [
      { node: 'frontend', title: 'User requests device registration', file: 'src/App.jsx', fn: 'Device registration flow', method: 'USER ACTION', request: 'User identity + device details', database: 'No direct browser database access.', response: 'Registration request is submitted.', direction: 'REQUEST' },
      { node: 'client', title: 'Frontend sends registration request', file: 'src/services/api.js', fn: 'Device registration API', method: 'HTTP REQUEST', request: 'Authenticated user + device identity', database: 'No database operation.', response: 'Request is sent through the API service.', direction: 'REQUEST' },
      { node: 'proxy', title: 'Vite forwards request', file: 'vite.config.js', fn: 'server.proxy', method: 'HTTP FORWARD', request: 'Device registration request', database: 'No database operation.', response: 'Request is forwarded to FastAPI.', direction: 'REQUEST' },
      { node: 'backend', title: 'Backend validates device request', file: 'Backend/main.py', fn: 'Device registration endpoint', method: 'API VALIDATION', request: 'User, organisation and device details', database: 'Validates the authenticated user and device information.', response: 'Registration request is checked.', direction: 'REQUEST' },
      { node: 'database', title: 'Device is stored as pending', file: 'Backend/database.py', fn: 'Device registration database operation', method: 'SQL INSERT', request: 'New device details', database: 'Stores the device with pending approval status.', response: 'Pending device record is created.', direction: 'DATABASE' },
      { node: 'policy', title: 'Admin approval is required', file: 'Backend/main.py', fn: 'Device approval checks', method: 'ACCESS CONTROL', request: 'Pending device + administrator identity', database: 'Checks administrator permissions before approval.', response: 'Device remains pending until an authorised admin approves it.', direction: 'REQUEST' },
      { node: 'backend', title: 'Administrator approves device', file: 'Backend/main.py', fn: 'Device approval endpoint', method: 'API ACTION', request: 'Pending device ID + admin authorisation', database: 'Approval operation updates the device status.', response: 'Device becomes active after successful approval.', direction: 'REQUEST' },
      { node: 'database', title: 'Approved device status is saved', file: 'Backend/database.py', fn: 'Device status update', method: 'SQL UPDATE', request: 'Device ID + approved status', database: 'Persists the active device status.', response: 'Device is now approved.', direction: 'DATABASE' },
      { node: 'frontend', title: 'User can use the approved device', file: 'src/App.jsx', fn: 'Device state refresh', method: 'UI STATE UPDATE', request: 'Updated device status', database: 'No database operation in React.', response: 'Approved device can proceed through the configured login and security checks.', direction: 'RESPONSE' },
    ],
  },
  denied: {
    label: 'Login — invalid credentials',
    steps: [
      { node: 'frontend', title: 'User submits login form', file: 'src/App.jsx', fn: 'handleLogin(event)', method: 'USER ACTION', request: 'Email + password + device ID', database: 'No browser database access.', response: 'Calls login().', direction: 'REQUEST' },
      { node: 'client', title: 'Frontend sends login request', file: 'src/services/api.js', fn: 'login() → apiRequest()', method: 'POST /api/auth/login', request: 'Login JSON payload', database: 'No database operation.', response: 'Request sent through Vite.', direction: 'REQUEST' },
      { node: 'proxy', title: 'Vite forwards request', file: 'vite.config.js', fn: 'server.proxy', method: 'POST /auth/login', request: '/api/auth/login', database: 'No database operation.', response: 'Forwards request to FastAPI.', direction: 'REQUEST' },
      { node: 'backend', title: 'FastAPI checks login attempt', file: 'Backend/main.py', fn: 'login(data, request)', method: 'POST /auth/login', request: 'LoginRequest body', database: 'Opens PostgreSQL connection.', response: 'Rate-limit check begins.', direction: 'REQUEST' },
      { node: 'database', title: 'Credentials do not match', file: 'Backend/main.py / Backend/database.py', fn: 'authenticate_user()', method: 'SQL READ / UPDATE', request: 'Organisation + email + supplied password', database: 'User lookup and failed-login attempt recording.', response: 'Illustrative result: authenticate_user() returns None.', direction: 'DATABASE' },
      { node: 'backend', title: 'Backend rejects login', file: 'Backend/main.py', fn: 'login() raises HTTPException', method: 'HTTP 401', request: 'Authentication failed', database: 'No session is created.', response: '{ detail: "Invalid email or password" }', direction: 'RESPONSE' },
      { node: 'client', title: 'Frontend handles error', file: 'src/services/api.js', fn: 'apiRequest() throws Error', method: 'HTTP ERROR', request: 'HTTP 401 response', database: 'No database operation.', response: 'Error is passed back to handleLogin().', direction: 'RESPONSE' },
      { node: 'frontend', title: 'Login screen displays error', file: 'src/App.jsx', fn: 'handleLogin() catch block', method: 'UI STATE UPDATE', request: 'Authentication error', database: 'No session token is stored.', response: 'User remains on the login screen.', direction: 'RESPONSE' },
    ],
  },
}

const nodeInfo = [
  { id: 'frontend', label: 'React UI', sub: 'App.jsx · Login form', position: { x: 0, y: 130 }, icon: '▣' },
  { id: 'client', label: 'API service', sub: 'api.js · fetch()', position: { x: 230, y: 130 }, icon: '⇄' },
  { id: 'proxy', label: 'Vite proxy', sub: 'vite.config.js', position: { x: 460, y: 130 }, icon: '⇢' },
  { id: 'backend', label: 'FastAPI', sub: 'main.py · Routes', position: { x: 690, y: 130 }, icon: '⚡' },
  { id: 'database', label: 'PostgreSQL', sub: 'Users · Policies · MFA', position: { x: 920, y: 20 }, icon: '▤' },
  { id: 'policy', label: 'Policy engine', sub: 'Organisation · MFA', position: { x: 920, y: 210 }, icon: '◈' },
  { id: 'challenge', label: 'MFA challenge', sub: 'Challenge verification', position: { x: 1150, y: 20 }, icon: '✳' },
  { id: 'session', label: 'Session engine', sub: 'Device · Session · Token', position: { x: 1150, y: 210 }, icon: '◉' },
]

const connections = [
  ['frontend', 'client'],
  ['client', 'proxy'],
  ['proxy', 'backend'],
  ['backend', 'database'],
  ['backend', 'policy'],
  ['database', 'policy'],
  ['policy', 'challenge'],
  ['policy', 'session'],
  ['challenge', 'session'],
  ['session', 'backend'],
  ['backend', 'client'],
  ['client', 'frontend'],
]



function LiveMonitor({ organisationId, token }) {
  const [checks, setChecks] = useState({
    api: 'checking',
    database: 'checking',
    security: 'unknown',
  })
  const [alerts, setAlerts] = useState([])
  const [events, setEvents] = useState([])
  const [lastUpdated, setLastUpdated] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true

    async function refresh() {
      const [apiResult, dbResult] = await Promise.allSettled([
        getHealth(),
        getDatabaseHealth(),
      ])

      if (!active) return

      setChecks((previous) => ({
        ...previous,
        api:
          apiResult.status === 'fulfilled' &&
          apiResult.value?.status === 'healthy'
            ? 'healthy'
            : 'failed',
        database:
          dbResult.status === 'fulfilled' &&
          dbResult.value?.status === 'connected'
            ? 'healthy'
            : 'failed',
      }))

      if (!token || !organisationId) {
        setChecks((previous) => ({ ...previous, security: 'unknown' }))
        setError('Sign in as an administrator to load security events.')
        setLastUpdated(new Date())
        return
      }

      const [alertResult, eventResult] = await Promise.allSettled([
        getSecurityAlerts(organisationId, token, 60),
        getSecurityEvents(organisationId, token, {
          since_hours: 24,
          limit: 8,
        }),
      ])

      if (!active) return

      if (alertResult.status === 'fulfilled') {
        setAlerts(alertResult.value?.alerts || [])
      }

      if (eventResult.status === 'fulfilled') {
        const result = eventResult.value
        setEvents(
          Array.isArray(result)
            ? result
            : result?.events || result?.items || []
        )
      }

      setChecks((previous) => ({
        ...previous,
        security:
          alertResult.status === 'fulfilled' &&
          eventResult.status === 'fulfilled'
            ? 'healthy'
            : 'failed',
      }))

      setError(
        alertResult.status === 'rejected' ||
        eventResult.status === 'rejected'
          ? 'Some security monitoring data could not be loaded.'
          : ''
      )
      setLastUpdated(new Date())
    }

    refresh()
    const interval = setInterval(refresh, 10000)

    return () => {
      active = false
      clearInterval(interval)
    }
  }, [organisationId, token])

  function statusLabel(status) {
    if (status === 'healthy') return 'ONLINE'
    if (status === 'failed') return 'FAILED'
    if (status === 'checking') return 'CHECKING'
    return 'NOT AVAILABLE'
  }

  function eventName(event) {
    return event.event_type || event.action || event.event || 'Security event'
  }

  return (
    <div className="live-monitor">
      <div className="live-monitor-heading">
        <div>
          <span className="live-monitor-eyebrow">REAL APPLICATION STATUS</span>
          <h2>Live System Monitor</h2>
          <p>Checks the running API, database connection and security monitoring.</p>
        </div>
        <span className="live-monitor-live">
          <span /> LIVE · 10 SEC REFRESH
        </span>
      </div>

      <div className="live-monitor-grid">
        {[
          ['Backend API', checks.api, 'GET /health'],
          ['PostgreSQL', checks.database, 'GET /db-health'],
          ['Security monitoring', checks.security, 'Alerts + recent events'],
        ].map(([name, status, detail]) => (
          <div className="live-monitor-card" key={name}>
            <div className="live-monitor-card-top">
              <span>{name}</span>
              <span className={`live-status status-${status}`}>
                {statusLabel(status)}
              </span>
            </div>
            <strong className={`live-monitor-status-text status-text-${status}`}>
              {statusLabel(status)}
            </strong>
            <small>{detail}</small>
          </div>
        ))}
      </div>

      {error && <p className="live-monitor-message">{error}</p>}

      <div className="live-monitor-lower">
        <div className="live-monitor-panel">
          <div className="live-monitor-panel-heading">
            <h3>Security alerts</h3>
            <span>{alerts.length} detected · last 60 min</span>
          </div>
          {alerts.length === 0 ? (
            <p className="live-monitor-empty">
              No alerts returned for this period.
            </p>
          ) : (
            <div className="live-monitor-list">
              {alerts.slice(0, 6).map((alert, index) => (
                <div className="live-monitor-list-item" key={alert.id || index}>
                  <span className={`alert-severity severity-${String(alert.severity || 'medium').toLowerCase()}`}>
                    {alert.severity || 'NOTICE'}
                  </span>
                  <div>
                    <strong>{alert.description || alert.type || 'Security alert'}</strong>
                    <small>{alert.occurrences ? `${alert.occurrences} occurrences` : 'Review security activity'}</small>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="live-monitor-panel">
          <div className="live-monitor-panel-heading">
            <h3>Recent security events</h3>
            <span>Last 24 hours</span>
          </div>
          {events.length === 0 ? (
            <p className="live-monitor-empty">
              No recent events returned.
            </p>
          ) : (
            <div className="live-monitor-list">
              {events.slice(0, 6).map((event, index) => (
                <div className="live-monitor-list-item" key={event.id || index}>
                  <span className="event-dot" />
                  <div>
                    <strong>{eventName(event)}</strong>
                    <small>
                      {event.decision || event.status || event.severity || 'Recorded event'}
                      {event.created_at
                        ? ` · ${new Date(event.created_at).toLocaleTimeString()}`
                        : ''}
                    </small>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="live-monitor-footer">
        <span>
          {lastUpdated
            ? `Last checked: ${lastUpdated.toLocaleTimeString()}`
            : 'Connecting to application…'}
        </span>
        <span>Infrastructure status is separate from suspicious user activity.</span>
      </div>
    </div>
  )
}

export default function SystemSimulator({ organisationId, token }) {
  const [scenario, setScenario] = useState('normal')
  const [stepIndex, setStepIndex] = useState(0)
  const [playing, setPlaying] = useState(false)
  const [speed, setSpeed] = useState(1)

  const steps = scenarios[scenario].steps
  const current = steps[stepIndex]
  const isLast = stepIndex === steps.length - 1

  useEffect(() => {
    if (!playing) return undefined
    const timer = window.setInterval(() => {
      setStepIndex((previous) => {
        if (previous >= steps.length - 1) {
          setPlaying(false)
          return previous
        }
        return previous + 1
      })
    }, 1900 / speed)
    return () => window.clearInterval(timer)
  }, [playing, speed, steps.length])

  const nodes = useMemo(() => nodeInfo.map((node) => ({
    id: node.id,
    position: node.position,
    data: { label: (
      <div className={`sim-node ${current.node === node.id ? 'sim-node-active' : ''}`}>
        <span className="sim-node-icon">{node.icon}</span>
        <span className="sim-node-copy"><strong>{node.label}</strong><small>{node.sub}</small></span>
        {current.node === node.id && <i className="sim-node-live" />}
      </div>
    ) },
    style: {
      width: 190,
      padding: 0,
      border: '1px solid',
      borderColor: current.node === node.id ? '#35e99a' : '#263c32',
      borderRadius: 12,
      background: current.node === node.id ? '#10271d' : '#0b1712',
      color: '#e8f4ed',
      boxShadow: current.node === node.id ? '0 0 24px #21e58c35' : 'none',
    },
  })), [current.node])

  const edges = useMemo(() => connections.map(([source, target], index) => ({
    id: `e-${source}-${target}-${index}`,
    source,
    target,
    type: 'smoothstep',
    animated: current.node === source || current.node === target,
    markerEnd: { type: MarkerType.ArrowClosed, color: '#38c98b' },
    style: {
      stroke: current.node === source || current.node === target ? '#38e69a' : '#385347',
      strokeWidth: current.node === source || current.node === target ? 2.5 : 1.2,
    },
  })), [current.node])

  function nextStep() {
    setPlaying(false)
    setStepIndex((value) => Math.min(value + 1, steps.length - 1))
  }

  function reset() {
    setPlaying(false)
    setStepIndex(0)
  }

  return (
    <>
      <LiveMonitor organisationId={organisationId} token={token} />
      <section className="system-simulator">
      <div className="sim-heading">
        <div>
          <span className="eyebrow"><i className="sim-live-dot" /> INTERACTIVE ARCHITECTURE WALKTHROUGH</span>
          <h2>System simulator<span>.</span></h2>
          <p>Follow a request through the AdaptiveTrust application, backend and database.</p>
        </div>
        <span className="sim-demo-label">ILLUSTRATIVE TRACE</span>
      </div>

      <div className="sim-toolbar">
        <label className="sim-scenario-label">
          SCENARIO
          <select
            value={scenario}
            onChange={(event) => {
              setPlaying(false)
              setStepIndex(0)
              setScenario(event.target.value)
            }}
          >
            {Object.entries(scenarios).map(([key, value]) => (
              <option value={key} key={key}>{value.label}</option>
            ))}
          </select>
        </label>
        <div className="sim-controls">
          <button onClick={() => setPlaying((value) => !value)} className="sim-primary">
            {playing ? 'Ⅱ Pause' : '▶ Play'}
          </button>
          <button onClick={nextStep} disabled={isLast}>Next step →</button>
          <button onClick={reset}>↺ Reset</button>
          <label className="sim-speed">Speed
            <select value={speed} onChange={(event) => setSpeed(Number(event.target.value))}>
              <option value="0.5">0.5×</option>
              <option value="1">1×</option>
              <option value="1.5">1.5×</option>
              <option value="2">2×</option>
            </select>
          </label>
        </div>
      </div>

      <div className="sim-progress">
        <div><span>EXECUTION PROGRESS</span><strong>{stepIndex + 1} / {steps.length}</strong></div>
        <div className="sim-progress-track"><motion.span animate={{ width: `${((stepIndex + 1) / steps.length) * 100}%` }} /></div>
      </div>

      <div className="sim-flow">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          fitView
          fitViewOptions={{ padding: 0.2 }}
          minZoom={0.25}
          maxZoom={1.5}
          nodesDraggable={false}
          nodesConnectable={false}
          elementsSelectable={false}
          proOptions={{ hideAttribution: true }}
        >
          <Background color="#294638" gap={22} size={1} />
          <Controls />
          <MiniMap nodeColor={(node) => node.id === current.node ? '#36dc91' : '#284c3a'} maskColor="rgba(3, 10, 7, 0.7)" />
        </ReactFlow>
      </div>

      <div className="sim-step-heading">
        <div>
          <span className="eyebrow">CURRENT EXECUTION STEP · {current.direction}</span>
          <h3>{current.title}</h3>
        </div>
        <span className="sim-step-number">{String(stepIndex + 1).padStart(2, '0')}</span>
      </div>

      <AnimatePresence mode="wait">
        <motion.div
          key={`${scenario}-${stepIndex}`}
          className="sim-trace-grid"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: -8 }}
          transition={{ duration: 0.2 }}
        >
          <article className="sim-trace-card">
            <span>CODE LOCATION</span>
            <strong>{current.file}</strong>
            <code>{current.fn}</code>
          </article>
          <article className="sim-trace-card">
            <span>HTTP / OPERATION</span>
            <strong>{current.method}</strong>
            <code>{current.direction}</code>
          </article>
          <article className="sim-trace-card sim-trace-wide">
            <span>REQUEST / INPUT</span>
            <p>{current.request}</p>
          </article>
          <article className="sim-trace-card sim-trace-wide">
            <span>DATABASE ACTIVITY</span>
            <p>{current.database}</p>
          </article>
          <article className="sim-trace-card sim-trace-wide">
            <span>RESULT / RESPONSE</span>
            <p>{current.response}</p>
          </article>
        </motion.div>
      </AnimatePresence>

      <div className="sim-step-navigation">
        <button onClick={() => { setPlaying(false); setStepIndex((value) => Math.max(value - 1, 0)) }} disabled={stepIndex === 0}>← Previous</button>
        <span>{isLast ? 'Walkthrough complete' : 'Follow the highlighted node and animated connection'}</span>
        <button onClick={nextStep} disabled={isLast}>Next →</button>
      </div>

      <div className="sim-disclaimer">
        <strong>Demo mode:</strong> This is a code-based walkthrough using illustrative outcomes, not a live API execution. No credentials are sent and no database records are changed.
      </div>
      </section>
    </>
  )
}
