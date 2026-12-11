
const SIGNAL_LABELS = {
  new_device: "New device",
  unusual_ip: "Unusual IP address",
  unusual_location: "Unusual location",
  unusual_time: "Unusual access time",
  failed_verification: "Failed verification",
  high_request_count: "High request frequency",
  sensitive_page_access: "Sensitive page access",
  different_browser: "Different browser",
  multiple_locations: "Multiple locations",
}

export default function RiskSummary({
  riskScore = 0,
  decision = "allow",
  signals = [],
}) {
  const decisionText = decision.replaceAll("_", " ")

  return (
    <section className="security-panel">
      <h2>Risk assessment</h2>

      <p>
        Risk score: <strong>{riskScore}/100</strong>
      </p>

      <p>
        Decision: <strong>{decisionText}</strong>
      </p>

      <h3>Detected signals</h3>

      {signals.length === 0 ? (
        <p>No risk signals detected.</p>
      ) : (
        <ul>
          {signals.map((signal) => (
            <li key={signal}>
              {SIGNAL_LABELS[signal] || signal}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
