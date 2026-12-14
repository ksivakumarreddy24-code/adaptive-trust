import { useEffect, useState } from 'react'
import './OrganisationSettings.css'

async function request(path, token, options = {}) {
  const response = await fetch(`/api${path}`, { ...options, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}`, ...options.headers } })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : body.message || `Request failed (${response.status})`)
  return body
}
export default function OrganisationSettings({ organisationId, token }) {
  const [profile, setProfile] = useState(null)
  const [draft, setDraft] = useState({ primary_color: '#21e58c', tagline: '', logo_url: '', default_theme: 'dark' })
  const [busy, setBusy] = useState(false); const [error, setError] = useState(''); const [notice, setNotice] = useState('')
  useEffect(() => { if (!organisationId || !token) return; request(`/organisations/${organisationId}/profile`, token).then((value) => { setProfile(value); setDraft({ primary_color: value.branding?.primary_color || '#21e58c', tagline: value.branding?.tagline || '', logo_url: value.branding?.logo_url || '', default_theme: value.default_theme || 'dark' }) }).catch((e) => setError(e.message)) }, [organisationId, token])
  async function save(event) { event.preventDefault(); setBusy(true); setError(''); setNotice(''); try { const value = await request(`/organisations/${organisationId}/branding`, token, { method: 'PUT', body: JSON.stringify(draft) }); setProfile(value); setNotice('Organisation settings saved.') } catch (e) { setError(e.message) } finally { setBusy(false) } }
  if (error && !profile) return <article className="surface org-settings"><h3>Organisation settings</h3><p className="org-error">{error}</p><p className="org-help">Your account may not have org.view permission.</p></article>
  return <article className="surface org-settings"><div className="surface-heading"><div><span className="eyebrow">WORKSPACE CONFIGURATION</span><h3>Organisation profile & branding</h3></div></div>
    {profile && <><div className="org-profile-summary"><div className="org-color-dot" style={{ background: draft.primary_color }} /><div><strong>{profile.name}</strong><small>{profile.organisation_type} · {profile.organisation_id}</small></div></div>
      <form className="org-settings-form" onSubmit={save}><label>Brand primary colour<input type="color" value={draft.primary_color} onChange={(e) => setDraft({ ...draft, primary_color: e.target.value })} /></label><label>Tagline<input maxLength="120" value={draft.tagline} onChange={(e) => setDraft({ ...draft, tagline: e.target.value })} placeholder="Your organisation tagline" /></label><label className="org-wide">Logo URL (HTTPS)<input type="url" value={draft.logo_url} onChange={(e) => setDraft({ ...draft, logo_url: e.target.value })} placeholder="https://example.org/logo.png" /></label><label>Default theme<select value={draft.default_theme} onChange={(e) => setDraft({ ...draft, default_theme: e.target.value })}><option value="dark">Dark</option><option value="light">Light</option></select></label><div className="org-wide org-actions"><button className="approve-button" disabled={busy}>{busy ? 'Saving…' : 'Save organisation settings'}</button></div></form></>}
    {error && <p className="org-error">{error}</p>}{notice && <p className="org-notice">{notice}</p>}
  </article>
}
