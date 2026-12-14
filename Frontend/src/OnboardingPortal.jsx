import { useEffect, useState } from 'react'
import { getOrCreateBrowserIdentity, saveBrowserIdentity } from './services/deviceIdentity'
import './OnboardingPortal.css'
import { useAdaptiveTheme } from './hooks/useAdaptiveTheme'
import ThemeToggle from './components/ThemeToggle'

// Send portal requests to the backend and show an error if the server rejects them.
const api = async (path, options = {}, token = '') => {
  const response = await fetch(`/api${path}`, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}), ...options.headers },
  })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : body.message || `Request failed (${response.status})`)
  return body
}

function Shell({ title, children, theme, onToggle }) {
  return <main className="onboard-shell login-screen"><div className="login-orb orb-one" /><div className="login-orb orb-two" /><div className="login-grid" /><ThemeToggle theme={theme} onToggle={onToggle} /><header><span className="onboard-mark">AT</span><div><b>ADAPTIVE<span>TRUST</span></b><small>ZERO-TRUST SECURITY PLATFORM</small></div></header><section className="onboard-card"><p className="eyebrow">ADAPTIVETRUST · ONBOARDING</p><h1>{title}</h1>{children}</section><footer>Identity · Device · Context · Continuous Trust</footer></main>
}

// Show the correct screen for organisation applications, platform admins or invitations.
export default function OnboardingPortal({ mode }) {
  const [theme, toggleTheme] = useAdaptiveTheme()
  const [form, setForm] = useState({ organisation_name: '', organisation_type: 'hospital', official_email: '', domain: '', contact_name: '', contact_phone: '', address: '', city: '', country: 'India', website: '', first_admin_name: '', first_admin_email: '' })
  const [email, setEmail] = useState(() => new URLSearchParams(location.search).get('email') || '')
  const [password, setPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [showBootstrapPassword, setShowBootstrapPassword] = useState(false)
  const [showResetPassword, setShowResetPassword] = useState(false)
  const [bootstrapSecret, setBootstrapSecret] = useState('')
  const [bootstrapName, setBootstrapName] = useState('')
  const [bootstrapPassword, setBootstrapPassword] = useState('')
  const [platformInitialized, setPlatformInitialized] = useState(null)
  const [resetPassword, setResetPassword] = useState('')
  const [resetSent, setResetSent] = useState(false)
  const [resetCompleted, setResetCompleted] = useState(false)
  const [resetEmail, setResetEmail] = useState(() => new URLSearchParams(location.search).get('email') || '')
  const [resetOrgCode, setResetOrgCode] = useState(() => new URLSearchParams(location.search).get('org') || '')
  const [resetToken] = useState(() => new URLSearchParams(location.hash.replace(/^#/, '')).get('token') || new URLSearchParams(location.search).get('token') || '')
  const [resetType] = useState(() => new URLSearchParams(location.hash.replace(/^#/, '')).get('type') || new URLSearchParams(location.search).get('type') || 'tenant')
  const [token, setToken] = useState(() => sessionStorage.getItem('at.platform.token') || '')
  const [admin, setAdmin] = useState(null)
  const [applications, setApplications] = useState([])
  const [status, setStatus] = useState('pending')
  const [inviteToken, setInviteToken] = useState(() => new URLSearchParams(location.hash.replace(/^#/, '')).get('token') || new URLSearchParams(location.search).get('token') || '')
  const [invitePassword, setInvitePassword] = useState('')
  const [deviceName, setDeviceName] = useState('First admin browser')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')

  const update = (key) => (event) => setForm((current) => ({ ...current, [key]: event.target.value }))
  const run = async (work) => { setBusy(true); setError(''); setNotice(''); try { await work() } catch (e) { setError(e.message || 'The request failed.') } finally { setBusy(false) } }

  async function loadApplications(nextStatus = status) {
    const result = await api(`/platform/applications?status=${nextStatus}`, {}, token)
    setApplications(result.applications || [])
  }
  useEffect(() => {
    if (mode !== 'platform') return undefined
    api('/platform/status').then((result) => setPlatformInitialized(Boolean(result.initialized))).catch((err) => { setPlatformInitialized(true); setError(`${err.message || 'Could not check platform setup.'} Setup is hidden until the server can confirm that no administrator exists.`) })
  }, [mode])
  useEffect(() => {
    if (mode !== 'platform' || !token) return undefined
    let cancelled = false
    api(`/platform/applications?status=${status}`, {}, token)
      .then((result) => { if (!cancelled) setApplications(result.applications || []) })
      .catch((err) => { if (!cancelled) setError(err.message || 'Could not load applications.') })
    return () => { cancelled = true }
  }, [mode, token, status])

  if (mode === 'apply') return <Shell title="Apply for an organisation workspace" theme={theme} onToggle={toggleTheme}>
    <form className="onboard-form" onSubmit={(e) => { e.preventDefault(); run(async () => { const result = await api('/organisations/apply', { method: 'POST', body: JSON.stringify(form) }); setNotice(`Application submitted. Reference: ${result.application_id}. Status: pending review.`) }) }}>
      <div className="onboard-grid">
        <label>Organisation name<input required value={form.organisation_name} onChange={update('organisation_name')} /></label>
        <label>Organisation type<select value={form.organisation_type} onChange={update('organisation_type')}><option value="hospital">Hospital</option><option value="college">College</option><option value="school">School</option><option value="office">Office</option><option value="enterprise">Enterprise</option><option value="other">Other</option></select></label>
        <label>Official email<input type="email" required value={form.official_email} onChange={update('official_email')} /></label>
        <label>Organisation domain<input required placeholder="example.org" value={form.domain} onChange={update('domain')} /></label>
        <label>Contact person<input required value={form.contact_name} onChange={update('contact_name')} /></label>
        <label>Contact phone<input value={form.contact_phone} onChange={update('contact_phone')} /></label>
        <label>City<input value={form.city} onChange={update('city')} /></label><label>Country<input value={form.country} onChange={update('country')} /></label>
        <label className="wide">Address<textarea value={form.address} onChange={update('address')} /></label>
        <label>Website<input value={form.website} onChange={update('website')} /></label>
        <label>First admin name<input required value={form.first_admin_name} onChange={update('first_admin_name')} /></label>
        <label className="wide">First admin email<input type="email" required value={form.first_admin_email} onChange={update('first_admin_email')} /></label>
      </div>
      {error && <p className="onboard-error">{error}</p>}{notice && <p className="onboard-success">{notice}</p>}
      <button disabled={busy}>{busy ? 'SUBMITTING…' : 'SUBMIT APPLICATION'}</button>
    </form><p className="onboard-footnote">Applications are reviewed by an AdaptiveTrust Platform Super Admin. Submission does not create an active workspace.</p>
  </Shell>

  if (mode === 'invite') return <Shell title="Accept your administrator invitation" theme={theme} onToggle={toggleTheme}>
    <form className="onboard-form" onSubmit={(e) => { e.preventDefault(); run(async () => {
      if (!inviteToken) throw new Error('Invitation token is missing from this link.')
      const identity = await getOrCreateBrowserIdentity(`adaptive-trust-invite:${inviteToken}`)
      const result = await api('/organisations/invitations/accept', { method: 'POST', body: JSON.stringify({ token: inviteToken, password: invitePassword, public_key: identity.publicKey, device_name: deviceName }) })
      await saveBrowserIdentity(`${result.organisation_id}:${result.user_email || ''}`, identity, result.device_id)
      window.history.replaceState(null, '', window.location.pathname)
      setNotice(`Administrator account and first browser activated for ${result.user_email}. Organisation code: ${result.organisation_code}. Sign in with that email and complete MFA setup if required.`)
    }) }}>
      <label>Invitation token<input required value={inviteToken} onChange={(e) => setInviteToken(e.target.value)} /></label>
      <label>Create password<input type="password" minLength="12" required value={invitePassword} onChange={(e) => setInvitePassword(e.target.value)} /></label>
      <label>First browser name<input minLength="2" required value={deviceName} onChange={(e) => setDeviceName(e.target.value)} /></label>
      {error && <p className="onboard-error">{error}</p>}{notice && <p className="onboard-success">{notice}</p>}
      <button disabled={busy}>{busy ? 'ACTIVATING…' : 'ACCEPT INVITATION & ACTIVATE BROWSER'}</button>
    </form><p className="onboard-footnote">The invitation is single-use and expires after three days. Use HTTPS or localhost for browser cryptography.</p>
  </Shell>

  if (mode === 'reset') return <Shell title={resetToken ? 'Choose a new password' : 'Reset your password'} theme={theme} onToggle={toggleTheme}>
    {resetToken ? (resetCompleted ? <div className="onboard-form">
      <p className="onboard-success">Your password has been updated. Please sign in again using your new password.</p>
      <button type="button" onClick={() => { window.location.href = resetType === 'platform' ? '/platform-admin' : '/' }}>RETURN TO SIGN IN</button>
    </div> : <form className="onboard-form" onSubmit={(e) => { e.preventDefault(); run(async () => { await api('/auth/password/reset', { method: 'POST', body: JSON.stringify({ token: resetToken, password: resetPassword }) }); setResetCompleted(true); setResetPassword('') }) }}>
      <label>New password<div className="password-input-row"><input type={showResetPassword ? 'text' : 'password'} minLength="12" maxLength="128" required value={resetPassword} onChange={(e) => setResetPassword(e.target.value)} autoComplete="new-password" /><button type="button" className="password-visibility-toggle" onClick={() => setShowResetPassword((value) => !value)}>{showResetPassword ? 'Hide' : 'Show'}</button></div></label>
      {error && <p className="onboard-error">{error}</p>}
      <button disabled={busy}>{busy ? 'UPDATING…' : 'UPDATE PASSWORD'}</button>
    </form>) : (resetSent ? <div className="onboard-form">
      <p className="onboard-success">If the account details match, a password reset email has been requested. Check your inbox and spam folder. The link expires after 20 minutes.</p>
      <button type="button" onClick={() => { window.location.href = resetType === 'platform' ? '/platform-admin' : '/' }}>RETURN TO SIGN IN</button>
    </div> : <form className="onboard-form" onSubmit={(e) => { e.preventDefault(); run(async () => { await api('/auth/password/forgot', { method: 'POST', body: JSON.stringify({ account_type: resetType, email: resetEmail, organisation_code: resetType === 'tenant' ? resetOrgCode : undefined }) }); setResetSent(true) }) }}>
      <label>Account type<select value={resetType} disabled><option value="tenant">Organisation account</option><option value="platform">Platform administrator</option></select></label>
      <label>Email address<input type="email" required value={resetEmail} onChange={(e) => setResetEmail(e.target.value)} /></label>
      {resetType === 'tenant' && <label>Organisation code<input required value={resetOrgCode} onChange={(e) => setResetOrgCode(e.target.value.toUpperCase())} /></label>}
      {error && <p className="onboard-error">{error}</p>}
      <button disabled={busy}>{busy ? 'SENDING…' : 'SEND RESET EMAIL'}</button>
    </form>)}
    <p className="onboard-footnote">Reset links expire after 20 minutes and can be used once. All active sessions are revoked after a successful password change. If no email arrives, ask the server administrator to check SMTP configuration and backend logs.</p>
  </Shell>

  return <Shell title="Platform administration" theme={theme} onToggle={toggleTheme}>
    {!token ? (platformInitialized === null ? <p className="onboard-footnote">Checking platform administrator setup…</p> : !platformInitialized ? <form className="onboard-form" onSubmit={(e) => { e.preventDefault(); run(async () => { const result = await api('/platform/bootstrap', { method: 'POST', body: JSON.stringify({ bootstrap_secret: bootstrapSecret, full_name: bootstrapName, email, password: bootstrapPassword }) }); setNotice(result.message || 'Platform administrator created. Sign in below.'); setPlatformInitialized(true); setBootstrapSecret(''); setBootstrapPassword('') }) }}>
      <p className="onboard-footnote">First-time setup is available only while no Platform Super Admin exists. Keep the bootstrap secret private.</p>
      <label>Bootstrap secret<input type="password" minLength="32" required value={bootstrapSecret} onChange={(e) => setBootstrapSecret(e.target.value)} /></label>
      <label>Full name<input required minLength="2" value={bootstrapName} onChange={(e) => setBootstrapName(e.target.value)} /></label>
      <label>Email address<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
      <label>Create password<div className="password-input-row"><input type={showBootstrapPassword ? 'text' : 'password'} minLength="12" required value={bootstrapPassword} onChange={(e) => setBootstrapPassword(e.target.value)} /><button type="button" className="password-visibility-toggle" onClick={() => setShowBootstrapPassword((value) => !value)}>{showBootstrapPassword ? 'Hide' : 'Show'}</button></div></label>
      {error && <p className="onboard-error">{error}</p>}{notice && <p className="onboard-success">{notice}</p>}
      <button disabled={busy}>{busy ? 'CREATING…' : 'CREATE PLATFORM ADMIN'}</button>
    </form> : <form className="onboard-form" onSubmit={(e) => { e.preventDefault(); run(async () => { const result = await api('/platform/login', { method: 'POST', body: JSON.stringify({ email, password }) }); sessionStorage.setItem('at.platform.token', result.access_token); setToken(result.access_token); setAdmin(result.admin); setPassword('') }) }}>
      <label>Platform admin email<input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></label>
      <label>Password<div className="password-input-row"><input type={showPassword ? 'text' : 'password'} required value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" /><button type="button" className="password-visibility-toggle" onClick={() => setShowPassword((value) => !value)}>{showPassword ? 'Hide' : 'Show'}</button></div></label>
      {error && <p className="onboard-error">{error}</p>}{notice && <p className="onboard-success">{notice}</p>}<button disabled={busy}>{busy ? 'SIGNING IN…' : 'SIGN IN'}</button>
      <button type="button" className="text-button" onClick={() => { window.location.href = '/reset-password?type=platform' }}>Forgot password?</button>
      <p className="onboard-footnote">Platform admin accounts are separate from organisation accounts.</p>
    </form>) : <div className="platform-panel">
      <div className="platform-toolbar"><span>Signed in: {admin?.full_name || 'Platform administrator'}</span><button className="secondary" onClick={() => run(async () => { await api('/platform/logout', { method: 'POST' }, token); sessionStorage.removeItem('at.platform.token'); setToken(''); setAdmin(null) })}>Sign out</button></div>
      <div className="platform-filters"><h2>Organisation applications</h2><select value={status} onChange={(e) => setStatus(e.target.value)}><option value="pending">Pending</option><option value="approved">Approved</option><option value="rejected">Rejected</option></select></div>
      {applications.length === 0 ? <p className="onboard-footnote">No {status} applications.</p> : applications.map((item) => <article className="application-row" key={item.application_id}><div><b>{item.organisation_name}</b><span>{item.organisation_type} · {item.domain || 'Domain not provided'}</span><span>{item.official_email} · {item.city || ''} {item.country || ''}</span><span>First admin: {item.first_admin_name} ({item.first_admin_email})</span>{item.organisation_id && <span>Organisation: {item.organisation_id}</span>}<small>{new Date(item.created_at).toLocaleString()}</small></div>{item.status === 'pending' && <div className="application-actions"><button disabled={busy} onClick={() => run(async () => { const result = await api(`/platform/applications/${item.application_id}/approve`, { method: 'POST' }, token); setNotice(`${result.message}. Organisation code: ${result.organisation_code}`); await loadApplications() })}>Approve & invite</button><button className="danger" disabled={busy} onClick={() => run(async () => { await api(`/platform/applications/${item.application_id}/reject`, { method: 'POST', body: JSON.stringify({ notes: 'Rejected by Platform Super Admin' }) }, token); await loadApplications() })}>Reject</button></div>}{item.status === 'approved' && item.organisation_id && <div className="application-actions"><button className="secondary" disabled={busy} onClick={() => run(async () => { await api(`/platform/organisations/${item.organisation_id}/status?active=${item.organisation_active ? 'false' : 'true'}`, { method: 'POST' }, token); await loadApplications() })}>{item.organisation_active ? 'Suspend organisation' : 'Reactivate organisation'}</button></div>}</article>)}
      {error && <p className="onboard-error">{error}</p>}{notice && <p className="onboard-success">{notice}</p>}
    </div>}
  </Shell>
}
