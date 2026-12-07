
export default function SessionManagement({
  sessions = [],
  onRevoke,
  revokingSessionId = null,
}) {
  return (
    <section className="security-panel">
      <h2>Session management</h2>

      {sessions.length === 0 ? (
        <p>No sessions available.</p>
      ) : (
        <div className="security-table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Session ID</th>
                <th>Device ID</th>
                <th>Status</th>
                <th>Last activity</th>
                <th>Expiry</th>
                <th>Action</th>
              </tr>
            </thead>

            <tbody>
              {sessions.map((session) => {
                const isActive = session.status === "active"
                const isRevoking =
                  revokingSessionId === session.session_id

                return (
                  <tr key={session.session_id}>
                    <td>{session.session_id}</td>
                    <td>{session.device_id}</td>
                    <td>{session.status}</td>
                    <td>
                      {session.last_activity
                        ? new Date(
                            session.last_activity
                          ).toLocaleString()
                        : "—"}
                    </td>
                    <td>
                      {session.expires_at
                        ? new Date(
                            session.expires_at
                          ).toLocaleString()
                        : "—"}
                    </td>
                    <td>
                      {isActive && (
                        <button
                          type="button"
                          disabled={!onRevoke || isRevoking}
                          onClick={() =>
                            onRevoke?.(session.session_id)
                          }
                        >
                          {isRevoking ? "Revoking..." : "Revoke"}
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
