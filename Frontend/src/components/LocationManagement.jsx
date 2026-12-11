import { useEffect, useMemo, useState } from 'react'
import {
  getLocationHierarchy,
  getLocationHistory,
  createLocationBuilding,
  createLocationFloor,
  createLocationZone,
  createLocationQrToken,
  redeemLocationQrToken,
} from '../services/api'

export default function LocationManagement({ organisationId, token }) {
  const [hierarchy, setHierarchy] = useState([])
  const [history, setHistory] = useState([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  const [building, setBuilding] = useState({
  name: '', address: '', city: '', country: '',
  latitude: '', longitude: '',
})

  const [floor, setFloor] = useState({
    building_id: '', name: '', floor_number: 0,
  })
  const [zone, setZone] = useState({
    floor_id: '', name: '', zone_type: 'general',
  })

  const [selectedZone, setSelectedZone] = useState('')
  const [qrToken, setQrToken] = useState('')
  const [qrExpiry, setQrExpiry] = useState('')
  const [checkInToken, setCheckInToken] = useState('')
  const [checkInResult, setCheckInResult] = useState(null)

  const floors = useMemo(
    () => hierarchy.flatMap((item) => item.floors || []),
    [hierarchy]
  )

  async function loadLocations() {
    setLoading(true)
    setError('')

    try {
      const [hierarchyData, historyData] = await Promise.all([
        getLocationHierarchy(organisationId, token),
        getLocationHistory(organisationId, token),
      ])

      setHierarchy(hierarchyData.buildings || [])
      setHistory(historyData.observations || [])
    } catch (err) {
      setError(err.message || 'Unable to load location information.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    // Intentionally load once when the authenticated organisation changes.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    loadLocations()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [organisationId, token])

  async function submitAction(action, successMessage) {
    setError('')
    setMessage('')
    setCheckInResult(null)

    try {
      await action()
      setMessage(successMessage)
      await loadLocations()
    } catch (err) {
      setError(err.message || 'The operation could not be completed.')
    }
  }

  async function handleCreateBuilding(event) {
  event.preventDefault()

  const payload = {
    ...building,
    latitude: building.latitude === '' ? null : Number(building.latitude),
    longitude: building.longitude === '' ? null : Number(building.longitude),
  }

  await submitAction(
    () => createLocationBuilding(organisationId, payload, token),
    'Building created successfully.'
  )

  setBuilding({
    name: '', address: '', city: '', country: '',
    latitude: '', longitude: '',
  })
}

  async function handleCreateFloor(event) {
    event.preventDefault()
    await submitAction(
      () => createLocationFloor(organisationId, {
        ...floor,
        floor_number: Number(floor.floor_number),
      }, token),
      'Floor created successfully.'
    )
    setFloor({ building_id: '', name: '', floor_number: 0 })
  }

  async function handleCreateZone(event) {
    event.preventDefault()
    await submitAction(
      () => createLocationZone(organisationId, zone, token),
      'Zone created successfully.'
    )
    setZone({ floor_id: '', name: '', zone_type: 'general' })
  }

  async function handleGenerateQr() {
    setError('')
    setMessage('')
    setQrToken('')
    setQrExpiry('')

    try {
      const result = await createLocationQrToken(
        organisationId, selectedZone, token, 5
      )
      setQrToken(result.qr_token || result.token || '')
      setQrExpiry(result.expires_at || '')
      setMessage('Temporary check-in token generated. Share it only with the intended user.')
    } catch (err) {
      setError(err.message || 'Unable to generate QR check-in token.')
    }
  }

  async function handleCheckIn(event) {
    event.preventDefault()
    setError('')
    setMessage('')
    setCheckInResult(null)

    try {
      const result = await redeemLocationQrToken(checkInToken.trim(), token)
      setCheckInResult(result)
      setCheckInToken('')
      setMessage('Location check-in recorded successfully.')
      await loadLocations()
    } catch (err) {
      setError(err.message || 'Location check-in failed.')
    }
  }

  return (
    <section className="location-workspace">
      <div className="location-heading">
        <div>
          <span className="eyebrow">PHYSICAL ACCESS INTELLIGENCE</span>
          <h2>Location management</h2>
          <p>Manage hospital buildings, floors, zones and verified QR check-ins.</p>
        </div>
        <button className="refresh-button" onClick={loadLocations} disabled={loading}>
          {loading ? 'Loading…' : 'Refresh locations'}
        </button>
      </div>

      {error && <div className="notice notice-error">{error}</div>}
      {message && <div className="notice notice-success">{message}</div>}

      <div className="location-form-grid">
        <article className="surface location-card">
          <h3>Create building</h3>
          <form onSubmit={handleCreateBuilding}>
            <label>Building name</label>
            <input required minLength="2" value={building.name}
              onChange={(e) => setBuilding({ ...building, name: e.target.value })} />
            <label>Address</label>
            <input value={building.address}
              onChange={(e) => setBuilding({ ...building, address: e.target.value })} />
            <label>City</label>
            <input value={building.city}
              onChange={(e) => setBuilding({ ...building, city: e.target.value })} />
            <label>Country</label>
            <input value={building.country}
              onChange={(e) => setBuilding({ ...building, country: e.target.value })} />
              <label>Latitude (optional)</label>
            <input
              type="number"
              step="any"
              min="-90"
              max="90"
              placeholder="e.g. 13.03297"
              value={building.latitude}
              onChange={(e) => setBuilding({ ...building, latitude: e.target.value })}
            />
              <label>Longitude (optional)</label>
            <input
              type="number"
              step="any"
              min="-180"
              max="180"
              placeholder="e.g. 77.59218"
              value={building.longitude}
              onChange={(e) => setBuilding({ ...building, longitude: e.target.value })}
            />
            <button className="approve-button" type="submit">Add building</button>
          </form>
        </article>

        <article className="surface location-card">
          <h3>Create floor</h3>
          <form onSubmit={handleCreateFloor}>
            <label>Building</label>
            <select required value={floor.building_id}
              onChange={(e) => setFloor({ ...floor, building_id: e.target.value })}>
              <option value="">Select building</option>
              {hierarchy.map((item) => (
                <option key={item.id} value={item.id}>{item.name}</option>
              ))}
            </select>
            <label>Floor name</label>
            <input required value={floor.name}
              onChange={(e) => setFloor({ ...floor, name: e.target.value })} />
            <label>Floor number</label>
            <input required type="number" min="-5" max="200"
              value={floor.floor_number}
              onChange={(e) => setFloor({ ...floor, floor_number: e.target.value })} />
            <button className="approve-button" type="submit">Add floor</button>
          </form>
        </article>

        <article className="surface location-card">
          <h3>Create zone</h3>
          <form onSubmit={handleCreateZone}>
            <label>Floor</label>
            <select required value={zone.floor_id}
              onChange={(e) => setZone({ ...zone, floor_id: e.target.value })}>
              <option value="">Select floor</option>
              {floors.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name} · Floor {item.floor_number}
                </option>
              ))}
            </select>
            <label>Zone name</label>
            <input required value={zone.name}
              onChange={(e) => setZone({ ...zone, name: e.target.value })} />
            <label>Zone type</label>
            <select value={zone.zone_type}
              onChange={(e) => setZone({ ...zone, zone_type: e.target.value })}>
              <option value="general">General</option>
              <option value="ward">Ward</option>
              <option value="icu">ICU</option>
              <option value="emergency">Emergency</option>
              <option value="laboratory">Laboratory</option>
              <option value="pharmacy">Pharmacy</option>
              <option value="operation_theatre">Operation theatre</option>
            </select>
            <button className="approve-button" type="submit">Add zone</button>
          </form>
        </article>
      </div>

      <article className="surface location-card">
        <div className="surface-heading">
          <div><span className="eyebrow">ORGANISATION STRUCTURE</span><h3>Building hierarchy</h3></div>
          <span className="subtle-count">{hierarchy.length} BUILDINGS</span>
        </div>

        {hierarchy.length === 0 ? (
          <div className="empty-state">No buildings created yet.</div>
        ) : hierarchy.map((item) => (
          <div className="location-building" key={item.id}>
            <strong>{item.name}</strong>
            <small>{[item.city, item.country].filter(Boolean).join(', ')}</small>
            {(item.floors || []).map((floorItem) => (
              <div className="location-floor" key={floorItem.id}>
                <b>{floorItem.name} · Floor {floorItem.floor_number}</b>
                <div className="location-zones">
                  {(floorItem.zones || []).map((zoneItem) => (
                    <span className="location-zone" key={zoneItem.id}>
                      {zoneItem.name} <small>{zoneItem.zone_type}</small>
                    </span>
                  ))}
                  {(floorItem.zones || []).length === 0 && <small>No zones</small>}
                </div>
              </div>
            ))}
          </div>
        ))}
      </article>

      <div className="location-form-grid">
        <article className="surface location-card">
          <span className="eyebrow">SHORT-LIVED ACCESS</span>
          <h3>Generate check-in token</h3>
          <p>Generate a single-use token for a zone. It expires after five minutes.</p>
          <label>Choose zone</label>
          <select value={selectedZone} onChange={(e) => setSelectedZone(e.target.value)}>
            <option value="">Select a zone</option>
            {hierarchy.flatMap((buildingItem) =>
              (buildingItem.floors || []).flatMap((floorItem) =>
                (floorItem.zones || []).map((zoneItem) => (
                  <option key={zoneItem.id} value={zoneItem.id}>
                    {buildingItem.name} / {floorItem.name} / {zoneItem.name}
                  </option>
                ))
              )
            )}
          </select>
          <button className="approve-button" disabled={!selectedZone} onClick={handleGenerateQr}>
            Generate token
          </button>
          {qrToken && (
            <div className="qr-token-display">
              <strong>Single-use check-in token</strong>
              <code>{qrToken}</code>
              <button type="button" className="text-button"
                onClick={() => navigator.clipboard.writeText(qrToken)}>
                Copy token
              </button>
              <small>Expires: {qrExpiry ? new Date(qrExpiry).toLocaleString() : 'In five minutes'}</small>
            </div>
          )}
        </article>

        <article className="surface location-card">
          <span className="eyebrow">INDOOR LOCATION</span>
          <h3>Redeem check-in token</h3>
          <p>Submit a valid token to record the authenticated user's zone check-in.</p>
          <form onSubmit={handleCheckIn}>
            <label>Check-in token</label>
            <input required minLength="20" value={checkInToken}
              onChange={(e) => setCheckInToken(e.target.value)}
              placeholder="Paste the single-use token" />
            <button className="approve-button" type="submit">Record check-in</button>
          </form>
          {checkInResult && (
            <div className="qr-token-display">
              <strong>Check-in recorded</strong>
              <p>
                {checkInResult.building?.name || 'Unknown building'} /{' '}
                {checkInResult.floor?.name || 'Unknown floor'} /{' '}
                {checkInResult.zone?.name || 'Unknown zone'}
              </p>
            </div>
          )}
        </article>
      </div>

      <article className="surface location-card">
        <div className="surface-heading">
          <div><span className="eyebrow">LOCATION AUDIT TRAIL</span><h3>Recent location observations</h3></div>
          <span className="subtle-count">{history.length} OBSERVATIONS</span>
        </div>
        <div className="table-scroll">
          <table className="data-table">
            <thead>
              <tr><th>USER</th><th>SOURCE</th><th>LOCATION</th><th>OBSERVED</th></tr>
            </thead>
            <tbody>
              {history.map((item) => (
                <tr key={item.id}>
                  <td>{item.user_name || item.user_id}</td>
                  <td><span className="status-badge active">{item.source}</span></td>
                  <td>{[
                    item.country, item.building, item.floor, item.zone,
                  ].filter(Boolean).join(' / ') || 'Approximate location unavailable'}</td>
                  <td>{item.observed_at ? new Date(item.observed_at).toLocaleString() : '—'}</td>
                </tr>
              ))}
              {history.length === 0 && (
                <tr><td colSpan="4" className="table-empty">No location observations recorded yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>
        <p className="location-disclaimer">
          IP geolocation is approximate and is not proof of physical presence.
          QR check-in records a valid token redemption, not independently verified GPS position.
        </p>
      </article>
    </section>
  )
}