

const API_BASE_URL = '/api'

async function apiRequest(endpoint, options = {}) {
  const { token, ...fetchOptions } = options

  const response = await fetch(`${API_BASE_URL}${endpoint}`, {
    ...fetchOptions,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...fetchOptions.headers,
    },
  })

  const data = await response.json().catch(() => ({}))

  if (!response.ok) {
    const detail = data.detail

    const errorMessage = Array.isArray(detail)
      ? detail.map((item) => {
          const field = item.loc?.join('.') || 'request'
          return `${field}: ${item.msg}`
        }).join(' | ')
      : typeof detail === 'string'
        ? detail
        : data.message || `Request failed with status ${response.status}`

    throw new Error(errorMessage)
  }

  return data
}


export function login(credentials) {
  return apiRequest('/auth/login', {
    method: 'POST',
    body: JSON.stringify(credentials),
  })
}

export function getHealth() {
  return apiRequest('/health')
}

export function getDatabaseHealth() {
  return apiRequest('/db-health')
}

export function getDashboardSummary(organisationId, token) {
  return apiRequest(`/dashboard/${organisationId}/summary`, { token })
}

export function getDashboardEvents(organisationId, token) {
  return apiRequest(`/dashboard/${organisationId}/events`, { token })
}

export function getDevices(organisationId, token) {
  return apiRequest(`/organisations/${organisationId}/devices`, { token })
}

export function approveDevice(organisationId, deviceId, token) {
  return apiRequest(
    `/organisations/${organisationId}/devices/${deviceId}/approve`,
    { method: 'POST', token }
  )
}

export function revokeDevice(organisationId, deviceId, token) {
  return apiRequest(
    `/organisations/${organisationId}/devices/${deviceId}/revoke`,
    { method: 'POST', token }
  )
}

export function getMySessions(token) {
  return apiRequest('/sessions/me', { token })
}

export function revokeSession(sessionId, token) {
  return apiRequest(`/sessions/${sessionId}/revoke`, {
    method: 'POST',
    token,
  })
}

export function getHospitalRecords(token) {
  return apiRequest('/protected/hospital-records', { token })
}

export function getLocationHierarchy(organisationId, token) {
  return apiRequest(`/locations/${organisationId}/hierarchy`, { token })
}

export function getLocationHistory(organisationId, token) {
  return apiRequest(`/locations/${organisationId}/history`, { token })
}

export function createLocationQrToken(organisationId, zoneId, token, lifetimeMinutes = 5) {
  return apiRequest(`/locations/${organisationId}/qr-tokens`, {
    method: 'POST',
    token,
    body: JSON.stringify({ zone_id: zoneId, lifetime_minutes: lifetimeMinutes }),
  })
}

export function redeemLocationQrToken(qrToken, token) {
  return apiRequest('/locations/check-in', {
    method: 'POST',
    token,
    body: JSON.stringify({ qr_token: qrToken }),
  })
}

export function createLocationBuilding(organisationId, data, token) {
  return apiRequest(`/locations/${organisationId}/buildings`, {
    method: 'POST',
    token,
    body: JSON.stringify(data),
  })
}

export function createLocationFloor(organisationId, data, token) {
  return apiRequest(`/locations/${organisationId}/floors`, {
    method: 'POST',
    token,
    body: JSON.stringify(data),
  })
}

export function createLocationZone(organisationId, data, token) {
  return apiRequest(`/locations/${organisationId}/zones`, {
    method: 'POST',
    token,
    body: JSON.stringify(data),
  })
}


export function getSecurityEvents(
  organisationId,
  token,
  filters = {}
) {
  const params = new URLSearchParams()

  if (filters.decision) {
    params.set('decision', filters.decision)
  }

  if (filters.event_type) {
    params.set('event_type', filters.event_type)
  }

  params.set('since_hours', String(filters.since_hours ?? 24))
  params.set('limit', String(filters.limit ?? 50))
  params.set('offset', String(filters.offset ?? 0))

  return apiRequest(
    `/monitoring/${organisationId}/events?${params.toString()}`,
    { token }
  )
}

export function getSecurityAnalytics(
  organisationId,
  token,
  sinceHours = 24
) {
  const params = new URLSearchParams({
    since_hours: String(sinceHours),
  })

  return apiRequest(
    `/monitoring/${organisationId}/analytics?${params.toString()}`,
    { token }
  )
}

export function getSecurityAlerts(
  organisationId,
  token,
  sinceMinutes = 60
) {
  const params = new URLSearchParams({
    since_minutes: String(sinceMinutes),
  })

  return apiRequest(
    `/monitoring/${organisationId}/alerts?${params.toString()}`,
    { token }
  )
}


export function getSecurityPolicy(organisationId, token) {
  return apiRequest(`/policies/${organisationId}`, { token })
}

export function updateSecurityPolicy(organisationId, policy, token) {
  return apiRequest(`/policies/${organisationId}`, {
    method: 'PUT',
    token,
    body: JSON.stringify(policy),
  })
}

export function getSecurityPolicyHistory(organisationId, token) {
  return apiRequest(`/policies/${organisationId}/history`, { token })
}


export function verifyMfaLogin(challenge, code) {
  return apiRequest('/auth/mfa/verify', {
    method: 'POST',
    body: JSON.stringify({
      challenge_id: challenge.challenge_id,
      challenge_token: challenge.challenge_token,
      code,
    }),
  })
}


export function createSessionDeviceChallenge(sessionId, token) {
  return apiRequest(`/sessions/${sessionId}/challenge`, {
    method: 'POST',
    token,
  })
}

export function verifySessionDeviceChallenge(sessionId, token, nonce, signature) {
  return apiRequest(`/sessions/${sessionId}/verify`, {
    method: 'POST',
    token,
    body: JSON.stringify({ nonce, signature }),
  })
}

export async function lookupOrganisation(code) {
  const response = await fetch(
    `/api/organisations/lookup/${encodeURIComponent(code.trim())}`
  )

  const data = await response.json()

  if (!response.ok) {
    throw new Error(data.detail || "Organisation lookup failed")
  }

  return data
}