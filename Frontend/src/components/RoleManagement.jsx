import { useEffect, useMemo, useState } from 'react'
import './RoleManagement.css'

async function request(path, token, options = {}) {
  const response = await fetch(`/api${path}`, { ...options, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}`, ...options.headers } })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(typeof body.detail === 'string' ? body.detail : body.message || `Request failed (${response.status})`)
  return body
}

export default function RoleManagement({ organisationId, token }) {
  const [roles, setRoles] = useState([])
  const [catalogue, setCatalogue] = useState([])
  const [held, setHeld] = useState([])
  const [selected, setSelected] = useState(null)
  const [draft, setDraft] = useState({ key: '', display_name: '', description: '', permissions: [], self_registerable: false })
  const [createMode, setCreateMode] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const base = `/organisations/${organisationId}`

  useEffect(() => {
    if (!organisationId || !token) return
    let cancelled = false
    Promise.all([request(`/organisations/${organisationId}/roles`, token), request('/rbac/permissions', token), request('/me/permissions', token)])
      .then(([nextRoles, nextCatalogue, me]) => { if (!cancelled) { setRoles(nextRoles); setCatalogue(nextCatalogue); setHeld(me.permissions || []) } })
      .catch((e) => { if (!cancelled) setError(e.message) })
    return () => { cancelled = true }
  }, [organisationId, token])

  const editableCatalogue = useMemo(() => catalogue.filter((item) => held.includes(item.key)), [catalogue, held])
  function choose(role) {
    setSelected(role)
    setCreateMode(false)
    setDraft({ key: role.key, display_name: role.display_name, description: role.description || '', permissions: role.permissions || [], self_registerable: role.self_registerable })
  }
  function togglePermission(key) {
    setDraft((old) => ({ ...old, permissions: old.permissions.includes(key) ? old.permissions.filter((p) => p !== key) : [...old.permissions, key] }))
  }
  async function save(event) {
    event.preventDefault(); setBusy(true); setError(''); setNotice('')
    try {
      if (createMode) {
        await request(`${base}/roles`, token, { method: 'POST', body: JSON.stringify(draft) })
        setNotice('Role created successfully.')
      } else {
        await request(`${base}/roles/${selected.role_id}/permissions`, token, { method: 'PUT', body: JSON.stringify({ permissions: draft.permissions, self_registerable: draft.self_registerable }) })
        setNotice('Role permissions updated.')
      }
      const [nextRoles, nextCatalogue, me] = await Promise.all([request(`${base}/roles`, token), request('/rbac/permissions', token), request('/me/permissions', token)])
      setRoles(nextRoles); setCatalogue(nextCatalogue); setHeld(me.permissions || []); setSelected(null); setCreateMode(false)
    } catch (e) { setError(e.message) } finally { setBusy(false) }
  }
  if (error && !roles.length && !catalogue.length) return <article className="surface role-panel"><h3>Role management</h3><p className="role-error">{error}</p><p className="role-hint">Your account may not have roles.view permission.</p></article>
  return <article className="surface role-panel">
    <div className="surface-heading"><div><span className="eyebrow">ACCESS GOVERNANCE</span><h3>Role & permission management</h3></div><button className="text-button" onClick={() => { setCreateMode(true); setSelected(null); setDraft({ key: '', display_name: '', description: '', permissions: [], self_registerable: false }); setError(''); setNotice('') }}>+ Create role</button></div>
    <p className="role-hint">Only permissions you currently hold can be granted. The server checks every change and prevents removing the organisation's last role manager.</p>
    <div className="role-layout"><div className="role-list">{roles.map((role) => <button key={role.role_id} className={`role-choice ${selected?.role_id === role.role_id ? 'active' : ''}`} onClick={() => choose(role)}><span><strong>{role.display_name}</strong><small>{role.key} · {role.active_members} active members</small></span><b>{role.is_system ? 'SYSTEM' : 'CUSTOM'}</b></button>)}</div>
      {(selected || createMode) ? <form className="role-editor" onSubmit={save}>
        <h4>{createMode ? 'Create a role' : `Edit ${selected.display_name}`}</h4>
        {createMode && <><label>Role key<input required pattern="[a-z][a-z0-9_]{1,19}" value={draft.key} onChange={(e) => setDraft({ ...draft, key: e.target.value })} placeholder="for example, analyst" /></label><label>Display name<input required minLength="2" maxLength="80" value={draft.display_name} onChange={(e) => setDraft({ ...draft, display_name: e.target.value })} /></label><label>Description<input maxLength="300" value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })} /></label></>}
        <div className="permission-heading">Available permissions</div><div className="permission-grid">{editableCatalogue.map((permission) => <label key={permission.key} className="permission-option"><input type="checkbox" checked={draft.permissions.includes(permission.key)} onChange={() => togglePermission(permission.key)} /><span><strong>{permission.key}</strong><small>{permission.description}</small></span></label>)}</div>
        <label className="role-check"><input type="checkbox" checked={draft.self_registerable} onChange={(e) => setDraft({ ...draft, self_registerable: e.target.checked })} /> Allow users to request this role during registration</label>
        <div className="role-actions"><button className="approve-button" disabled={busy}>{busy ? 'Saving…' : createMode ? 'Create role' : 'Save permissions'}</button><button type="button" className="revoke-button" onClick={() => { setSelected(null); setCreateMode(false) }}>Cancel</button></div>
      </form> : <div className="role-empty">Select a role to review its permissions, or create a new role.</div>}
    </div>{error && <p className="role-error">{error}</p>}{notice && <p className="role-notice">{notice}</p>}
  </article>
}
