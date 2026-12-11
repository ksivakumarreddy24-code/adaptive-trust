
import { useEffect, useState } from 'react'
import {
  getSecurityEvents,
  getSecurityAnalytics,
  getSecurityAlerts,
} from '../services/api'
import './SecurityIntelligence.css'

const SIGNAL_LABELS = {
  new_device: 'New device detected',
  unusual_ip: 'Unusual IP address',
  unusual_location: 'Unusual location',
  unusual_time: 'Unusual access time',
  failed_verification: 'Failed verification',
  high_request_count: 'High request count',
  sensitive_page_access: 'Sensitive page accessed',
  different_browser: 'Different browser detected',
  multiple_locations: 'Multiple locations detected',
  ml_anomaly: 'Machine learning anomaly',
}

function formatDate(value) {
  if (!value) return 'N/A'

  const date = new Date(value)

  return Number.isNaN(date.getTime())
    ? 'N/A'
    : date.toLocaleString()
}

function riskLevel(score) {
  if (score >= 70) return 'high'
  if (score >= 35) return 'medium'
  return 'low'
}

function displayDecision(value) {
  return String(value || 'unknown').replaceAll('_', ' ')
}

function SecurityIntelligence({ organisationId, token }) {
  const [analytics, setAnalytics] = useState(null)
  const [events, setEvents] = useState([])
  const [alerts, setAlerts] = useState([])

  const [decision, setDecision] = useState('')
  const [eventType, setEventType] = useState('')
  const [sinceHours, setSinceHours] = useState('24')
  const [expandedEvent, setExpandedEvent] = useState(null)
  const [expandedAlert, setExpandedAlert] = useState(null)

  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [lastUpdated, setLastUpdated] = useState(null)

  async function loadIntelligence() {
    if (!organisationId || !token) return

    setLoading(true)
    setError('')

    try {
      const [analyticsData, eventData, alertData] = await Promise.all([
        getSecurityAnalytics(
          organisationId,
          token,
          Number(sinceHours)
        ),
        getSecurityEvents(organisationId, token, {
          decision: decision || undefined,
          event_type: eventType.trim() || undefined,
          since_hours: Number(sinceHours),
          limit: 100,
          offset: 0,
        }),
        getSecurityAlerts(organisationId, token, 60),
      ])

      setAnalytics(analyticsData)
      setEvents(
        Array.isArray(eventData)
          ? eventData
          : eventData.events || []
      )
      setAlerts(alertData.alerts || [])
      setLastUpdated(new Date())
    } catch (err) {
      setError(err.message || 'Unable to load security intelligence.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    // Intentionally load once when the authenticated organisation changes.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    loadIntelligence()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [organisationId, token])

  const decisions = analytics?.decisions || {}

  const decisionItems = [
    { key: 'allow', label: 'Allowed' },
    { key: 'monitor', label: 'Monitored' },
    { key: 'step_up', label: 'Step-up verification' },
    { key: 'restrict', label: 'Restricted' },
    { key: 'deny', label: 'Denied' },
    { key: 'revoke', label: 'Revoked' },
  ]

  return (
    <section className="security-intelligence" id="intelligence">
      <div className="intelligence-heading">
        <div>
          <span className="eyebrow">UNIFIED SECURITY MONITORING</span>
          <h2>Security intelligence<span>.</span></h2>
          <p>
            Investigate access decisions, risk activity and security alerts
            across this organisation.
          </p>
        </div>

        <button
          className="intelligence-refresh"
          onClick={loadIntelligence}
          disabled={loading}
        >
          {loading ? 'Refreshing…' : '↻ Refresh intelligence'}
        </button>
      </div>

      {error && (
        <div className="intelligence-error">
          {error}
        </div>
      )}

      <div className="intelligence-meta">
        <span>
          {lastUpdated
            ? `Last updated: ${lastUpdated.toLocaleTimeString()}`
            : 'Waiting for security data'}
        </span>
        <span>Alert window: Last 60 minutes</span>
      </div>

      <div className="intelligence-metrics">
        <article className="surface intelligence-metric">
          <span>TOTAL SECURITY EVENTS</span>
          <strong>{analytics?.total_events ?? '—'}</strong>
          <small>Last {sinceHours} hours</small>
        </article>

        <article className="surface intelligence-metric">
          <span>AVERAGE RISK SCORE</span>
          <strong>{analytics?.average_risk_score ?? '—'}</strong>
          <small>Risk indicator, not probability</small>
        </article>

        <article className="surface intelligence-metric">
          <span>MAXIMUM RISK SCORE</span>
          <strong>{analytics?.maximum_risk_score ?? '—'}</strong>
          <small>Highest recorded score</small>
        </article>

        <article className="surface intelligence-metric">
          <span>ACTIVE ALERTS</span>
          <strong>{alerts.length}</strong>
          <small>Detected in the last 60 minutes</small>
        </article>
      </div>

      <article className="surface intelligence-decisions">
        <div className="surface-heading">
          <div>
            <span className="eyebrow">ACCESS DECISIONS</span>
            <h3>Security decision breakdown</h3>
          </div>
        </div>

        <div className="decision-grid">
          {decisionItems.map((item) => (
            <div className="decision-item" key={item.key}>
              <span>{item.label}</span>
              <strong>{decisions[item.key] ?? 0}</strong>
            </div>
          ))}
        </div>
      </article>

      <article className="surface intelligence-alerts">
        <div className="surface-heading">
          <div>
            <span className="eyebrow">THREAT DETECTION</span>
            <h3>Security alerts</h3>
          </div>
          <span className="subtle-count">
            {alerts.length} DETECTED
          </span>
        </div>

        {alerts.length === 0 ? (
          <div className="intelligence-empty">
            No alerts detected in the selected alert window.
          </div>
        ) : (
          <div className="alert-list">
            {alerts.map((alert, index) => (
              <div className="alert-item" key={`${alert.alert_type}-${index}`}>
                <button
                  className="alert-summary"
                  onClick={() =>
                    setExpandedAlert(
                      expandedAlert === index ? null : index
                    )
                  }
                >
                  <span className="alert-severity">
                    {alert.severity || 'Notice'}
                  </span>

                  <span className="alert-main">
                    <strong>
                      {displayDecision(alert.alert_type)}
                    </strong>
                    <small>{alert.description}</small>
                  </span>

                  <span className="alert-count">
                    {alert.occurrences ?? 0} events
                  </span>

                  <span>{expandedAlert === index ? '−' : '+'}</span>
                </button>

                {expandedAlert === index && (
                  <div className="alert-details">
                    {alert.user_id && (
                      <p>User ID: <code>{alert.user_id}</code></p>
                    )}
                    {alert.session_id && (
                      <p>Session ID: <code>{alert.session_id}</code></p>
                    )}
                    {alert.affected_sessions !== undefined && (
                      <p>
                        Affected sessions: {alert.affected_sessions}
                      </p>
                    )}
                    {alert.last_occurrence && (
                      <p>
                        Last occurrence: {formatDate(alert.last_occurrence)}
                      </p>
                    )}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </article>

      <article className="surface intelligence-events">
        <div className="surface-heading">
          <div>
            <span className="eyebrow">EVENT INVESTIGATION</span>
            <h3>Detailed security events</h3>
          </div>
          <span className="subtle-count">
            {events.length} RESULTS
          </span>
        </div>

        <div className="intelligence-filters">
          <select
            value={decision}
            onChange={(event) => setDecision(event.target.value)}
          >
            <option value="">All decisions</option>
            {decisionItems.map((item) => (
              <option key={item.key} value={item.key}>
                {item.label}
              </option>
            ))}
          </select>

          <input
            value={eventType}
            onChange={(event) => setEventType(event.target.value)}
            placeholder="Exact event type filter"
          />

          <select
            value={sinceHours}
            onChange={(event) => setSinceHours(event.target.value)}
          >
            <option value="1">Last hour</option>
            <option value="6">Last 6 hours</option>
            <option value="24">Last 24 hours</option>
            <option value="72">Last 3 days</option>
            <option value="168">Last 7 days</option>
            <option value="720">Last 30 days</option>
          </select>

          <button
            className="intelligence-apply"
            onClick={loadIntelligence}
            disabled={loading}
          >
            Apply filters
          </button>
        </div>

        {events.length === 0 ? (
          <div className="intelligence-empty">
            No events match these filters.
          </div>
        ) : (
          <div className="intelligence-event-list">
            {events.map((item) => {
              const score = Number(item.risk_score)
              const hasScore =
                item.risk_score !== null &&
                item.risk_score !== undefined &&
                Number.isFinite(score)
              const expanded = expandedEvent === item.id

              return (
                <div className="intelligence-event" key={item.id}>
                  <button
                    className="intelligence-event-summary"
                    onClick={() =>
                      setExpandedEvent(expanded ? null : item.id)
                    }
                  >
                    <span className={`event-risk-dot ${
                      hasScore ? riskLevel(score) : 'neutral'
                    }`} />

                    <span className="intelligence-event-main">
                      <strong>{displayDecision(item.event_type)}</strong>
                      <small>
                        {displayDecision(item.decision)} · {formatDate(item.created_at)}
                      </small>
                    </span>

                    <span className={`risk-chip ${
                      hasScore ? riskLevel(score) : 'neutral'
                    }`}>
                      {hasScore ? `RISK ${score}` : 'NO SCORE'}
                    </span>

                    <span>{expanded ? '−' : '+'}</span>
                  </button>

                  {expanded && (
                    <div className="intelligence-event-details">
                      <p>Event ID: <code>{item.id}</code></p>
                      {item.user_id && (
                        <p>User ID: <code>{item.user_id}</code></p>
                      )}
                      {item.device_id && (
                        <p>Device ID: <code>{item.device_id}</code></p>
                      )}
                      {item.session_id && (
                        <p>Session ID: <code>{item.session_id}</code></p>
                      )}

                      <strong>Triggered risk signals</strong>

                      {item.triggered_signals?.length ? (
                        <div className="signal-list">
                          {item.triggered_signals.map((signal) => (
                            <span key={signal}>
                              {SIGNAL_LABELS[signal] || displayDecision(signal)}
                            </span>
                          ))}
                        </div>
                      ) : (
                        <small>No triggered signals were returned.</small>
                      )}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </article>

      <p className="intelligence-disclaimer">
        Risk scores are rule-based and may include a limited ML contribution.
        They are security indicators, not probabilities of malicious activity.
      </p>
    </section>
  )
}

export default SecurityIntelligence
