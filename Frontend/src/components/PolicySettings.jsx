import { useEffect, useState } from 'react'
import {
  getSecurityPolicy,
  updateSecurityPolicy,
  getSecurityPolicyHistory,
} from '../services/api'

const DEFAULT_POLICY = {
  require_mfa: false,
  require_device_approval: true,
  idle_timeout_minutes: 30,
  absolute_session_hours: 8,
  monitor_threshold: 25,
  challenge_threshold: 50,
  restrict_threshold: 75,
}

function formatDate(value) {
  if (!value) return '—'
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString()
}

export default function PolicySettings({ organisationId, token }) {
  const [policy, setPolicy] = useState(DEFAULT_POLICY)
  const [history, setHistory] = useState([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  useEffect(() => {
    let cancelled = false

    async function load() {
      try {
        const [policyResult, historyResult] = await Promise.all([
          getSecurityPolicy(organisationId, token),
          getSecurityPolicyHistory(organisationId, token),
        ])
        if (cancelled) return
        setPolicy({ ...DEFAULT_POLICY, ...(policyResult.policy || {}) })
        setHistory(historyResult.history || [])
      } catch (err) {
        if (!cancelled) {
          setError(err.message || 'Unable to load organisation policies.')
        }
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    load()
    return () => { cancelled = true }
  }, [organisationId, token])


  function updateField(field, value) {
    setPolicy((current) => ({ ...current, [field]: value }))
  }

  async function handleSave(event) {
    event.preventDefault()
    setSaving(true)
    setError('')
    setMessage('')
    try {
      const result = await updateSecurityPolicy(organisationId, policy, token)
      setPolicy({ ...DEFAULT_POLICY, ...(result.policy || {}) })
      setMessage('Organisation security policy saved.')
      const historyResult = await getSecurityPolicyHistory(organisationId, token)
      setHistory(historyResult.history || [])
    } catch (err) {
      setError(err.message || 'Unable to save organisation policy.')
    } finally {
      setSaving(false)
    }
  }

  const fieldStyle = {
    display: 'grid',
    gap: 6,
    color: 'var(--text-primary, #e7edf5)',
    fontSize: 13,
  }
  const inputStyle = {
    width: '100%',
    padding: '10px 12px',
    border: '1px solid var(--border, #334155)',
    borderRadius: 8,
    background: 'var(--input-bg, #101a28)',
    color: 'inherit',
  }

  if (loading) {
    return <section className="surface" style={{ padding: 24 }}>Loading organisation policies…</section>
  }

  return (
    <section className="surface" style={{ padding: 24, display: 'grid', gap: 22 }}>
      <div>
        <span className="eyebrow">ORGANISATION GOVERNANCE</span>
        <h2 style={{ margin: '6px 0' }}>Security policies</h2>
        <p style={{ margin: 0, opacity: 0.72 }}>
          Configure authentication, session lifetime, device trust and adaptive risk decisions for this organisation.
        </p>
      </div>

      {error && <div className="notice notice-error" role="alert">{error}</div>}
      {message && <div className="notice notice-success" role="status">{message}</div>}

      <form onSubmit={handleSave} style={{ display: 'grid', gap: 22 }}>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: 14 }}>
          <label style={{ ...fieldStyle, border: '1px solid var(--border, #334155)', borderRadius: 10, padding: 14 }}>
            <span style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
              <input type="checkbox" checked={policy.require_mfa} onChange={(e) => updateField('require_mfa', e.target.checked)} />
              <strong>Require MFA for all active users</strong>
            </span>
            <small style={{ opacity: 0.7 }}>Enable only after every active user has enrolled an authenticator.</small>
          </label>
          <label style={{ ...fieldStyle, border: '1px solid var(--border, #334155)', borderRadius: 10, padding: 14 }}>
            <span style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
              <input type="checkbox" checked={policy.require_device_approval} onChange={(e) => updateField('require_device_approval', e.target.checked)} />
              <strong>Require administrator device approval</strong>
            </span>
            <small style={{ opacity: 0.7 }}>When disabled, pending devices can authenticate; revoked devices remain blocked.</small>
          </label>
        </div>

        <div>
          <h3>Session controls</h3>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 14 }}>
            <label style={fieldStyle}>Idle timeout (minutes)
              <input style={inputStyle} type="number" min="5" max="1440" value={policy.idle_timeout_minutes} onChange={(e) => updateField('idle_timeout_minutes', Number(e.target.value))} />
            </label>
            <label style={fieldStyle}>Absolute session lifetime (hours)
              <input style={inputStyle} type="number" min="1" max="168" value={policy.absolute_session_hours} onChange={(e) => updateField('absolute_session_hours', Number(e.target.value))} />
            </label>
          </div>
        </div>

        <div>
          <h3>Adaptive risk thresholds</h3>
          <p style={{ opacity: 0.7, fontSize: 13 }}>Risk below Monitor is allowed; higher bands trigger monitoring, step-up verification or restriction.</p>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: 14 }}>
            <label style={fieldStyle}>Monitor threshold
              <input style={inputStyle} type="number" min="1" max="99" value={policy.monitor_threshold} onChange={(e) => updateField('monitor_threshold', Number(e.target.value))} />
            </label>
            <label style={fieldStyle}>Challenge threshold
              <input style={inputStyle} type="number" min="2" max="100" value={policy.challenge_threshold} onChange={(e) => updateField('challenge_threshold', Number(e.target.value))} />
            </label>
            <label style={fieldStyle}>Restrict threshold
              <input style={inputStyle} type="number" min="3" max="100" value={policy.restrict_threshold} onChange={(e) => updateField('restrict_threshold', Number(e.target.value))} />
            </label>
          </div>
        </div>

        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          <button className="login-submit" type="submit" disabled={saving}>
            {saving ? 'SAVING…' : 'SAVE ORGANISATION POLICY'}
          </button>
          <button className="text-button" type="button" onClick={() => { setPolicy(DEFAULT_POLICY); setError(''); setMessage('Unsaved values reset to defaults.') }}>
            Reset form
          </button>
        </div>
      </form>

      <div>
        <h3>Policy change history</h3>
        {history.length === 0 ? (
          <p style={{ opacity: 0.7 }}>No policy changes recorded yet.</p>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table className="data-table">
              <thead><tr><th>CHANGED</th><th>ADMINISTRATOR</th><th>NEW SETTINGS</th></tr></thead>
              <tbody>
                {history.map((item) => (
                  <tr key={item.id}>
                    <td>{formatDate(item.changed_at)}</td>
                    <td><code>{String(item.changed_by).slice(0, 8)}…</code></td>
                    <td>
                      <details>
                        <summary>View policy values</summary>
                        <pre style={{ whiteSpace: 'pre-wrap', fontSize: 11 }}>{JSON.stringify(item.new_values, null, 2)}</pre>
                      </details>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  )
}
