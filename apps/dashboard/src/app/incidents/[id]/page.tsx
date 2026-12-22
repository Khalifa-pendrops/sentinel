import Link from 'next/link';
import { InvestigatorPanel } from '../../../components/InvestigatorPanel';
import { RemediationPanel } from '../../../components/RemediationPanel';
import { fetchIncidentDetail, fetchIncidentRemediation } from '../../../lib/api';
import { fetchCurrentSession } from '../../../lib/session';

interface IncidentDetailPageProps {
  params: Promise<{ id: string }>;
}

export default async function IncidentDetailPage({ params }: IncidentDetailPageProps): Promise<React.JSX.Element> {
  const { id } = await params;
  const [detail, remediation, session] = await Promise.all([
    fetchIncidentDetail(id),
    fetchIncidentRemediation(id),
    fetchCurrentSession(),
  ]);
  const canInvestigate = session === null ? true : session.permissions.includes('incidents:investigate');

  if (detail === null) {
    return (
      <main>
        <div className="page-header">
          <h1 className="page-title">Incident Not Found</h1>
          <Link href="/incidents">&larr; Back to Incidents</Link>
        </div>
        <div className="notice">
          Could not load incident <code className="mono">{id}</code>. Verify it exists for your organization and{' '}
          <code>apps/api</code> is running.
        </div>
      </main>
    );
  }

  const { attackStory, attackGraph, links, impact } = detail;
  const hasCrossDomain = links.some((link) => link.type === 'cross_domain');

  const detectionNodes = attackGraph.nodes.filter((node) => node.type === 'detection');
  const actorNodes = attackGraph.nodes.filter((node) => node.type === 'actor');
  const resourceNodes = attackGraph.nodes.filter((node) => node.type === 'resource');

  return (
    <main>
      <div className="page-header">
        <div>
          <div style={{ marginBottom: '8px' }}>
            <Link href="/incidents" className="muted">
              &larr; Back to Incidents
            </Link>
          </div>
          <h1 className="page-title">{attackStory.title}</h1>
          <div className="muted">
            <span className={'badge badge-' + attackStory.severity}>{attackStory.severity}</span>
            {hasCrossDomain ? <span className="badge badge-cross-domain">Cross-Domain</span> : null}{' '}
            <span className="mono" style={{ marginLeft: '8px' }}>
              {detail.id}
            </span>
          </div>
        </div>
        <div className="muted mono">{detail.createdAt}</div>
      </div>

      <div className="stats-grid">
        <div className="stat-card">
          <div className="stat-label">Confirmed</div>
          <div className="stat-value">{attackStory.evidenceSummary.confirmed}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Suspected</div>
          <div className="stat-value">{attackStory.evidenceSummary.suspected}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Not Detected</div>
          <div className="stat-value">{attackStory.evidenceSummary.not_detected}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Unknown</div>
          <div className="stat-value">{attackStory.evidenceSummary.unknown}</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">Confidence</div>
          <div className="stat-value">{Math.round(attackStory.confidence * 100)}%</div>
        </div>
      </div>

      <section className="card">
        <h2>Executive Summary</h2>
        <p style={{ margin: 0, lineHeight: 1.6, fontSize: '14px' }}>{attackStory.summary}</p>
      </section>

      <section className="card">
        <h2>Impact Analysis (Blast Radius)</h2>
        {impact === undefined ? (
          <div className="notice">
            Impact analysis data was not returned by <code>apps/api</code>. Restart <code>apps/api</code> so it loads
            the latest build.
          </div>
        ) : (
          <>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px' }}>
              <div>
                <span className={'badge badge-' + impact.impactLevel}>{impact.impactLevel} impact</span>
                {impact.crossDomainContainmentBroken ? (
                  <span className="badge badge-cross-domain">Containment Broken</span>
                ) : null}
              </div>
              <div className="mono">
                <strong>{impact.blastRadiusScore}</strong> / 100
              </div>
            </div>
            <div className="impact-meter-track">
              <div
                className={'impact-meter-fill impact-fill-' + impact.impactLevel}
                style={{ width: String(impact.blastRadiusScore) + '%' }}
              />
            </div>
            <p style={{ margin: '0 0 14px 0', lineHeight: 1.6, fontSize: '14px' }}>{impact.summary}</p>

            {impact.exposedCapabilities.length > 0 ? (
              <table>
                <thead>
                  <tr>
                    <th>Capability</th>
                    <th>Domain</th>
                    <th>Evidence</th>
                    <th>Rationale</th>
                  </tr>
                </thead>
                <tbody>
                  {impact.exposedCapabilities.map((cap) => (
                    <tr key={cap.category + ':' + cap.domain}>
                      <td>
                        <strong>{cap.label}</strong>
                      </td>
                      <td>
                        <span className={'badge badge-' + cap.domain}>{cap.domain}</span>
                      </td>
                      <td>
                        <span className={'badge badge-' + cap.evidenceLevel}>{cap.evidenceLevel}</span>
                      </td>
                      <td>{cap.rationale}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="muted">No specific exposed capabilities confirmed.</div>
            )}

            {impact.affectedAssets.length > 0 ? (
              <div style={{ marginTop: '14px' }}>
                <div className="stat-label">Affected Assets ({impact.affectedAssets.length})</div>
                <div className="asset-grid">
                  {impact.affectedAssets.map((asset) => (
                    <div key={asset.kind + ':' + asset.id} className="asset-chip">
                      <span className={'badge badge-' + asset.domain}>{asset.kind}</span>
                      <span className="mono">{asset.id}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            {impact.visibilityGaps.length > 0 ? (
              <div className="gap-box">
                <strong>Visibility Gaps (Unknown Scope)</strong>
                <ul>
                  {impact.visibilityGaps.map((gap, idx) => (
                    <li key={idx}>{gap}</li>
                  ))}
                </ul>
              </div>
            ) : null}

            {impact.recommendedPriorities.length > 0 ? (
              <div style={{ marginTop: '14px' }}>
                <div className="stat-label">Response Priorities</div>
                <ol className="remediation-list">
                  {impact.recommendedPriorities.map((step, idx) => (
                    <li key={idx}>{step}</li>
                  ))}
                </ol>
              </div>
            ) : null}
          </>
        )}
      </section>

      <section className="card">
        <h2>Chronological Attack Timeline</h2>
        {attackStory.timeline.length === 0 ? (
          <div className="muted">No event envelopes attached to this incident.</div>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Domain</th>
                <th>Action</th>
                <th>Actor</th>
                <th>Resource</th>
                <th>Evidence</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {attackStory.timeline.map((entry, idx) => (
                <tr key={entry.eventId + '-' + String(idx)}>
                  <td className="mono">{entry.timestamp}</td>
                  <td>
                    <span className={'badge badge-' + entry.domain}>{entry.domain}</span>
                  </td>
                  <td className="mono">{entry.action}</td>
                  <td className="mono">{entry.actor}</td>
                  <td className="mono">{entry.resource}</td>
                  <td>
                    <span className={'badge badge-' + entry.evidenceLevel}>{entry.evidenceLevel}</span>
                  </td>
                  <td>{entry.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="card">
        <h2>Attack Graph</h2>
        <div className="graph-columns">
          <div className="graph-column">
            <h3>Detections ({detectionNodes.length})</h3>
            {detectionNodes.map((node) => (
              <div key={node.id} className="node-chip">
                <div>{node.label}</div>
                <div className="muted mono">{node.id}</div>
              </div>
            ))}
          </div>
          <div className="graph-column">
            <h3>Actors ({actorNodes.length})</h3>
            {actorNodes.length === 0 ? (
              <div className="muted">No identified actors</div>
            ) : (
              actorNodes.map((node) => (
                <div key={node.id} className="node-chip mono">
                  {node.label}
                </div>
              ))
            )}
          </div>
          <div className="graph-column">
            <h3>Resources ({resourceNodes.length})</h3>
            {resourceNodes.length === 0 ? (
              <div className="muted">No identified resources</div>
            ) : (
              resourceNodes.map((node) => (
                <div key={node.id} className="node-chip mono">
                  {node.label}
                </div>
              ))
            )}
          </div>
        </div>

        {links.length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Link Type</th>
                <th>Evidence</th>
                <th>Detections</th>
              </tr>
            </thead>
            <tbody>
              {links.map((link) => (
                <tr key={link.id}>
                  <td>
                    <span className={'badge ' + (link.type === 'cross_domain' ? 'badge-cross-domain' : 'badge-low')}>
                      {link.type}
                    </span>
                  </td>
                  <td>{link.evidence}</td>
                  <td className="mono">{link.detectionIds.join(', ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="muted">No inter-detection correlation links reconstructed.</div>
        )}
      </section>

      <section className="card">
        <h2>Recommended Remediation</h2>
        <ul className="remediation-list">
          {attackStory.recommendedRemediation.map((step, idx) => (
            <li key={idx}>{step}</li>
          ))}
        </ul>
      </section>

      <RemediationPanel incidentId={detail.id} initialReport={remediation} />

      <section className="card">
        <h2>Incident Report (Markdown)</h2>
        <pre className="markdown-pre">{attackStory.narrativeMarkdown}</pre>
      </section>

      <InvestigatorPanel incidentId={detail.id} canInvestigate={canInvestigate} />
    </main>
  );
}
