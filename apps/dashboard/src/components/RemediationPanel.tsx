'use client';

import { useState } from 'react';
import type { RemediationVerificationResponse } from '../lib/api';

export function RemediationPanel({
  incidentId,
  initialReport,
}: {
  incidentId: string;
  initialReport: RemediationVerificationResponse | null;
}): React.JSX.Element {
  const [report, setReport] = useState<RemediationVerificationResponse | null>(initialReport);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function reverify(): Promise<void> {
    if (loading) {
      return;
    }
    setLoading(true);
    setError(null);

    try {
      const response = await fetch('/api/incidents/' + encodeURIComponent(incidentId) + '/remediation', {
        method: 'GET',
        cache: 'no-store',
      });
      const payload = (await response.json()) as RemediationVerificationResponse | { error?: string };
      if (!response.ok) {
        const message = 'error' in payload && typeof payload.error === 'string' ? payload.error : 'Request failed';
        setError(message + ' (HTTP ' + String(response.status) + ')');
        return;
      }
      setReport(payload as RemediationVerificationResponse);
    } catch {
      setError('Failed to reach remediation verification endpoint. Ensure apps/api is restarted.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <section className="card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', marginBottom: '10px' }}>
        <h2 style={{ margin: 0 }}>Remediation Verification</h2>
        <button
          type="button"
          className="investigator-button"
          style={{ padding: '6px 14px', fontSize: '12px' }}
          disabled={loading}
          onClick={(): void => {
            void reverify();
          }}
        >
          {loading ? 'Checking...' : 'Re-verify'}
        </button>
      </div>

      {error !== null ? (
        <div className="gap-box" style={{ borderColor: '#7f1d2d', background: '#3b1219', color: '#ff8e9e' }}>
          {error}
        </div>
      ) : null}

      {report === null ? (
        <div className="notice">
          Remediation verification data was not returned by <code>apps/api</code>. Restart <code>apps/api</code> to
          load the latest build, then click <strong>Re-verify</strong>.
        </div>
      ) : (
        <>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap', marginBottom: '10px' }}>
            <span className={'badge badge-' + report.overallStatus}>{report.overallStatus}</span>
            <span className="muted mono">
              Checked: {report.checkedAt} · Post-incident events: {report.postIncidentEventCount}
            </span>
          </div>
          <p style={{ margin: '0 0 12px 0', fontSize: '14px', lineHeight: 1.55 }}>{report.summary}</p>

          {report.checks.length === 0 ? (
            <div className="muted">No specific post-incident checks generated for this incident.</div>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Check</th>
                  <th>Domain</th>
                  <th>Evidence &amp; Rationale</th>
                </tr>
              </thead>
              <tbody>
                {report.checks.map((check) => (
                  <tr key={check.id}>
                    <td>
                      <span className={'badge badge-' + check.status}>{check.status}</span>
                    </td>
                    <td>
                      <strong>{check.title}</strong>
                    </td>
                    <td>
                      <span className={'badge badge-' + check.domain}>{check.domain}</span>
                    </td>
                    <td>
                      <div>{check.rationale}</div>
                      {check.evidenceEventIds.length > 0 ? (
                        <div className="muted mono" style={{ marginTop: '4px' }}>
                          Recurrence IDs: {check.evidenceEventIds.join(', ')}
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
    </section>
  );
}
