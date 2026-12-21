import Link from 'next/link';
import { fetchEvents } from '../lib/api';

export default async function EventExplorerPage(): Promise<React.JSX.Element> {
  const data = await fetchEvents();

  if (data === null) {
    return (
      <div className="notice">
        Unable to load events. Check <code>SENTINEL_API_URL</code> and <code>SENTINEL_API_KEY</code> are set, and{' '}
        <code>apps/api</code> is running.
      </div>
    );
  }

  return (
    <main>
      <div className="page-header">
        <div>
          <h1 className="page-title">Event Explorer</h1>
          <div className="muted">Raw normalized telemetry across application and cloud sources</div>
        </div>
        <Link href="/incidents">View Correlated Incidents &rarr;</Link>
      </div>

      {data.events.length === 0 ? (
        <div className="empty-state">No events yet.</div>
      ) : (
        <div className="card">
          <table>
            <thead>
              <tr>
                <th>ID</th>
                <th>Source</th>
                <th>Action</th>
                <th>Outcome</th>
                <th>Confidence</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {data.events.map((event) => (
                <tr key={event.id}>
                  <td className="mono">{event.id}</td>
                  <td>
                    <span className={'badge badge-' + event.sourceType}>{event.sourceType}</span>
                  </td>
                  <td className="mono">{event.actionType}</td>
                  <td>{event.outcomeStatus}</td>
                  <td>{Math.round(event.confidence * 100)}%</td>
                  <td className="mono">{event.timestamp}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </main>
  );
}
