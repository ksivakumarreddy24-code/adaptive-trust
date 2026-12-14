
import { useEffect, useMemo, useState } from 'react'
import {
  MapContainer,
  TileLayer,
  CircleMarker,
  Popup,
} from 'react-leaflet'
import 'leaflet/dist/leaflet.css'
import {
  getLocationHistory,
  getLocationHierarchy,
} from '../services/api'

function formatDate(value) {
  if (!value) return 'Unknown'
  const date = new Date(value)
  return Number.isNaN(date.getTime())
    ? 'Unknown'
    : date.toLocaleString()
}

function getCoordinates(item) {
  const latitude = Number(item.latitude)
  const longitude = Number(item.longitude)

  if (
    item.latitude === null ||
    item.longitude === null ||
    !Number.isFinite(latitude) ||
    !Number.isFinite(longitude) ||
    latitude < -90 ||
    latitude > 90 ||
    longitude < -180 ||
    longitude > 180
  ) {
    return null
  }

  return [latitude, longitude]
}

export default function GlobalLocationMap({ organisationId, token, theme = 'dark' }) {
  const [observations, setObservations] = useState([])
  const [buildings, setBuildings] = useState([])
  const [countryFilter, setCountryFilter] = useState('all')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  useEffect(() => {
    let cancelled = false

    async function loadData() {
      setLoading(true)
      setError('')

      try {
        const [historyData, hierarchyData] = await Promise.all([
          getLocationHistory(organisationId, token),
          getLocationHierarchy(organisationId, token),
        ])

        if (cancelled) return

        setObservations(historyData.observations || [])
        setBuildings(hierarchyData.buildings || [])
      } catch (err) {
        if (!cancelled) {
          setError(err.message || 'Unable to load location intelligence.')
        }
      } finally {
        if (!cancelled) setLoading(false)
      }
    }

    loadData()

    return () => {
      cancelled = true
    }
  }, [organisationId, token])

  const countries = useMemo(() => {
    return [...new Set(
      observations
        .map((item) => item.country)
        .filter(Boolean)
    )].sort()
  }, [observations])

  const filteredObservations = useMemo(() => {
    return observations.filter((item) => {
      const matchesCountry =
        countryFilter === 'all' || item.country === countryFilter

      const matchesSource =
        sourceFilter === 'all' || item.source === sourceFilter

      return matchesCountry && matchesSource
    })
  }, [observations, countryFilter, sourceFilter])

  const mappedObservations = filteredObservations.filter(
    (item) => getCoordinates(item) !== null
  )
  const mappedBuildings = buildings.filter(
  (building) => getCoordinates(building) !== null
)

  const indoorObservations = filteredObservations.filter(
    (item) => item.source === 'qr_check_in'
  )

  const sourceLabels = {
    ip_geolocation: 'IP geolocation',
    qr_check_in: 'QR check-in',
    gps: 'GPS',
    ble: 'BLE',
  }

  return (
    <section className="global-location-workspace">
      <div className="location-heading">
        <div>
          <span className="eyebrow">GLOBAL SECURITY INTELLIGENCE</span>
          <h2>Global location map</h2>
          <p>
            Explore available location observations and hospital
            building activity.
          </p>
        </div>

        <button
          className="refresh-button"
          onClick={() => window.location.reload()}
        >
          Refresh dashboard
        </button>
      </div>

      {error && <div className="notice notice-error">{error}</div>}

      <div className="global-location-stats">
        <article className="surface">
          <span>OBSERVATIONS</span>
          <strong>{observations.length}</strong>
        </article>
        <article className="surface">
          <span>MAPPED OBSERVATIONS</span>
          <strong>{mappedObservations.length}</strong>
        </article>
        <article className="surface">
          <span>COUNTRIES</span>
          <strong>{countries.length}</strong>
        </article>
        <article className="surface">
          <span>BUILDINGS</span>
          <strong>{buildings.length}</strong>
        </article>
      </div>

      <div className="surface global-map-card">
        <div className="global-map-toolbar">
          <div>
            <h3>Worldwide activity</h3>
            <p>
              User observations and registered building points with valid coordinates
              appear as separate map markers.
            </p>
          </div>

          <div className="global-map-filters">
            <select
              value={countryFilter}
              onChange={(event) => setCountryFilter(event.target.value)}
            >
              <option value="all">All countries</option>
              {countries.map((country) => (
                <option key={country} value={country}>
                  {country}
                </option>
              ))}
            </select>

            <select
              value={sourceFilter}
              onChange={(event) => setSourceFilter(event.target.value)}
            >
              <option value="all">All sources</option>
              <option value="ip_geolocation">IP geolocation</option>
              <option value="qr_check_in">QR check-in</option>
              <option value="gps">GPS</option>
              <option value="ble">BLE</option>
            </select>
          </div>
        </div>

        {loading ? (
          <div className="global-map-empty">Loading location intelligence…</div>
        ) : (
          <>
            <MapContainer
              key={`${countryFilter}-${sourceFilter}`}
              center={
                mappedObservations.length
                  ? getCoordinates(mappedObservations[0])
                  : mappedBuildings.length
                    ? getCoordinates(mappedBuildings[0])
                    : [20, 0]
              }
              zoom={mappedObservations.length ? 3 : mappedBuildings.length ? 13 : 2}
              scrollWheelZoom
              className="global-map"
            >
              <TileLayer
                attribution='&copy; OpenStreetMap contributors &copy; CARTO'
                url={theme === 'dark'
                  ? 'https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png'
                  : 'https://{s}.basemaps.cartocdn.com/light_all/{z}/{x}/{y}{r}.png'}
              />
              {mappedBuildings.map((building) => (
                <CircleMarker
                  key={`building-${building.id}`}
                  center={getCoordinates(building)}
                  radius={11}
                  pathOptions={{
                    color: '#2563eb',
                    fillColor: '#60a5fa',
                    fillOpacity: 0.9,
                    weight: 3,
                  }}
                >
                  <Popup>
                    <strong>{building.name}</strong>
                    <br />
                    Registered building / campus point
                    <br />
                    {[building.city, building.country].filter(Boolean).join(', ')}
                  </Popup>
                </CircleMarker>
              ))}

              {mappedObservations.map((item) => {
                const coordinates = getCoordinates(item)

                return (
                  <CircleMarker
                    key={item.id}
                    center={coordinates}
                    radius={7}
                    pathOptions={{
                      color: '#55e6a5',
                      fillColor: '#20d98b',
                      fillOpacity: 0.75,
                    }}
                  >
                    <Popup>
                      <strong>{item.user_name || 'Unknown user'}</strong>
                      <br />
                      Source: {sourceLabels[item.source] || item.source}
                      <br />
                      Country: {item.country || 'Unknown'}
                      <br />
                      Building: {item.building || 'Not available'}
                      <br />
                      Floor: {item.floor || 'Not available'}
                      <br />
                      Zone: {item.zone || 'Not available'}
                      <br />
                      Observed: {formatDate(item.observed_at)}
                    </Popup>
                  </CircleMarker>
                )
              })}
            </MapContainer>

            {mappedObservations.length === 0 && (
              <p className="global-map-empty">
                No user observations with coordinates match these filters.
                {mappedBuildings.length === 0
                  ? ' No registered buildings have map coordinates yet.'
                  : ' Registered building markers are shown separately.'}
                Indoor check-ins are listed below.
              </p>
            )}
          </>
        )}
      </div>

      <div className="surface global-map-card">
        <h3>Hospital location hierarchy</h3>
        <p className="location-disclaimer">
          Organisation → Building → Floor → Zone
        </p>

        {buildings.length === 0 ? (
          <p className="global-map-empty">No buildings registered.</p>
        ) : (
          buildings.map((building) => (
            <div className="location-building" key={building.id}>
              <strong>{building.name}</strong>
              <small>
                {[building.city, building.country]
                  .filter(Boolean)
                  .join(', ') || 'Address not available'}
              </small>

              {(building.floors || []).map((floor) => (
                <div className="location-floor" key={floor.id}>
                  <b>{floor.name} · Floor {floor.floor_number}</b>

                  <div className="location-zones">
                    {(floor.zones || []).map((zone) => (
                      <span className="location-zone" key={zone.id}>
                        {zone.name}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          ))
        )}
      </div>

      <div className="surface global-map-card">
        <h3>Indoor check-in activity</h3>
        <p className="location-disclaimer">
          QR check-ins identify a registered hospital zone.
          They do not independently prove physical presence.
        </p>

        {indoorObservations.length === 0 ? (
          <p className="global-map-empty">No QR check-ins available.</p>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>USER</th>
                  <th>BUILDING</th>
                  <th>FLOOR</th>
                  <th>ZONE</th>
                  <th>TIME</th>
                </tr>
              </thead>
              <tbody>
                {indoorObservations.map((item) => (
                  <tr key={item.id}>
                    <td>{item.user_name || 'Unknown'}</td>
                    <td>{item.building || '—'}</td>
                    <td>{item.floor || '—'}</td>
                    <td>{item.zone || '—'}</td>
                    <td>{formatDate(item.observed_at)}</td>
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
