
export default function SecurityEvents({ events = [] }) {
  return (
    <section className="security-panel">
      <h2>Recent security events</h2>

      {events.length === 0 ? (
        <p>No security events available.</p>
      ) : (
        <div className="security-table-wrapper">
          <table>
            <thead>
              <tr>
                <th>Event</th>
                <th>Risk score</th>
                <th>Decision</th>
                <th>Time</th>
              </tr>
            </thead>

            <tbody>
              {events.map((event) => (
                <tr key={event.id}>
                  <td>{event.event_type}</td>
                  <td>{event.risk_score ?? "—"}</td>
                  <td>{event.decision ?? "—"}</td>
                  <td>
                    {event.created_at
                      ? new Date(event.created_at).toLocaleString()
                      : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
