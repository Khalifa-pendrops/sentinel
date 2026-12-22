import Link from 'next/link';
import { fetchIncidents, fetchTelemetryGaps } from '../../lib/api';

export default async function IncidentsPage(): Promise<React.JSX.Element> {
  const [data, telemetry] = await Promise.all([fetchIncidents(), fetchTelemetryGaps()]);

  if (data === null) {
    return (
      <div className="notice">
        Unable to load incidents. Check <code>SENTINEL_API_URL</code> and <code>SENTINEL_API_KEY</code> are set, and{' '}
        <code>apps/api</code> is running.
      </div>
    );
  }

  const criticalCount = data.incidents.filter((item) => item.severity === 'critical').length;
  const crossDomainCount = data.incidents.filter((item) => item.hasCrossDomain).length;
  const totalConfirmed = data.incidents.reduce((sum, item) => sum + item.evidenceSummary.confirmed, 0);

  return (
    <main>
      <div className="page-header">
        <div>
          <h1 className="page-title">Incidents &amp; Attack Stories</h1>
          <div className="muted">Correlated multi-event and cross-domain security incidents</div>
        </div>
        <Link href="/">Raw Events &rarr;</Link>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">Total Incidents</div>
          <div className="stat-value">{data.incidents.length}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Critical</div>
          <div className="stat-value">{criticalCount}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Cross-Domain</div>
          <div className="stat-value">{crossDomainCount}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Confirmed Signals</div>
          <div className="stat-value">{totalConfirmed}</div>
        </div>
      </div>

      {telemetry !== null && telemetry.overallStatus !== 'healthy' ? (
        <div className="gap-box" style={{ marginTop: 0, marginBottom: '20px' }}>
          <strong>
            Telemetry Gap Alert ({telemetry.overallStatus.toUpperCase()}):
          </strong>{' '}
          {telemetry.summary}
        </div>
      ) : null}

      {data.incidents.length === 0 ? (
        <div className="empty-state">No correlated incidents recorded yet.</div>
      ) : (
        <div className="card">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Blast Radius</th>
                <th>Incident</th>
                <th>Detections</th>
                <th>Evidence</th>
                <th>Actors</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              {data.incidents.map((incident) => (
                <tr key={incident.id}>
                  <td>
                    <span className={'badge badge-' + incident.severity}>{incident.severity}</span>
                  </td>
                  <td>
                    {incident.blastRadiusScore !== undefined && incident.impactLevel !== undefined ? (
                      <>
                        <span className={'badge badge-' + incident.impactLevel}>{incident.blastRadiusScore}/100</span>
                        <div className="muted" style={{ marginTop: '4px' }}>
                          {incident.affectedDomains !== undefined && incident.affectedDomains.length > 0
                            ? incident.affectedDomains.join(', ')
                            : 'unknown'}
                        </div>
                      </>
                    ) : (
                      <span className="badge badge-unknown">pending api</span>
                    )}
                  </td>
                  <td>
                    <div>
                      <Link href={'/incidents/' + encodeURIComponent(incident.id)}>
                        <strong>{incident.title}</strong>
                      </Link>
                      {incident.hasCrossDomain ? (
                        <span className="badge badge-cross-domain">Cross-Domain</span>
                      ) : null}
                    </div>
                    <div className="muted mono">{incident.id}</div>
                  </td>
                  <td>
                    {incident.detectionCount} detections
                    <div className="muted">{incident.eventCount} events</div>
                  </td>
                  <td>
                    <span className="badge badge-confirmed">{incident.evidenceSummary.confirmed} confirmed</span>{' '}
                    {incident.evidenceSummary.suspected > 0 ? (
                      <span className="badge badge-suspected">{incident.evidenceSummary.suspected} suspected</span>
                    ) : null}
                  </td>
                  <td className="mono">{incident.actors.length > 0 ? incident.actors.join(', ') : 'Unknown'}</td>
                  <td className="mono">{incident.createdAt}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </main>
  );
}
