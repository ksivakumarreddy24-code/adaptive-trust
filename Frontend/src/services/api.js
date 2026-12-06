
const API_BASE_URL = 'http://127.0.0.1:8000'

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
    throw new Error(
      typeof data.detail === 'string'
        ? data.detail
        : `Request failed with status ${response.status}`
    )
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
