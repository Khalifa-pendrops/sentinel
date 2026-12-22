'use client';

import { useState, type FormEvent } from 'react';

type EvidenceLevel = 'confirmed' | 'suspected' | 'not_detected' | 'unknown';

interface InvestigationClaim {
  statement: string;
  tier: 'evidence' | 'derived_fact' | 'inference';
  evidenceLevel: EvidenceLevel;
  citations: string[];
}

interface InvestigationResponse {
  incidentId: string;
  question: string;
  mode: 'deterministic' | 'llm';
  confidence: 'confirmed' | 'suspected' | 'unknown';
  answer: string;
  claims: InvestigationClaim[];
  visibilityGaps: string[];
  followUpQuestions: string[];
  providerNote?: string;
}

const STARTER_QUESTIONS = [
  'What happened step by step?',
  'Which actors and resources are involved?',
  'What is the blast radius and impact?',
  'How are the application and cloud events linked?',
  'Was data exfiltrated?',
  'What should we remediate first?',
];

export function InvestigatorPanel({
  incidentId,
  canInvestigate = true,
}: {
  incidentId: string;
  canInvestigate?: boolean;
}): React.JSX.Element {
  const [question, setQuestion] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<InvestigationResponse[]>([]);

  async function askQuestion(promptText: string): Promise<void> {
    const trimmed = promptText.trim();
    if (trimmed.length === 0 || loading) {
      return;
    }

    setLoading(true);
    setError(null);

    try {
      const response = await fetch('/api/incidents/' + encodeURIComponent(incidentId) + '/investigate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: trimmed }),
      });

      const payload = (await response.json()) as InvestigationResponse | { error?: string };
      if (!response.ok) {
        const message = 'error' in payload && typeof payload.error === 'string' ? payload.error : 'Request failed';
        setError(message + ' (HTTP ' + String(response.status) + ')');
        return;
      }

      setHistory((prev) => [payload as InvestigationResponse, ...prev]);
      setQuestion('');
    } catch {
      setError('Failed to reach investigator service. Ensure apps/api is running and restarted.');
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    void askQuestion(question);
  }

  return (
    <section className="card">
      <h2>AI Investigator (Evidence-Grounded)</h2>
      <p className="muted" style={{ marginTop: 0 }}>
        Ask questions strictly grounded in this incident&apos;s detections, correlation links, graph, and blast radius.
        Unverified claims are explicitly reported as <strong>unknown</strong>.
      </p>

      {!canInvestigate ? (
        <div className="notice" style={{ marginBottom: '12px' }}>
          Read-only <strong>viewer</strong> role — a <strong>responder</strong> or <strong>admin</strong> account is
          required to run AI investigations.
        </div>
      ) : (
        <>
          <div className="chip-row">
            {STARTER_QUESTIONS.map((item) => (
              <button
                key={item}
                type="button"
                className="prompt-chip"
                disabled={loading}
                onClick={(): void => {
                  void askQuestion(item);
                }}
              >
                {item}
              </button>
            ))}
          </div>

          <form onSubmit={handleSubmit} className="investigator-form">
            <input
              type="text"
              className="investigator-input"
              placeholder="Ask about actors, timeline, blast radius, correlation links, gaps, or remediation..."
              value={question}
              maxLength={500}
              disabled={loading}
              onChange={(e): void => {
                setQuestion(e.target.value);
              }}
            />
            <button type="submit" className="investigator-button" disabled={loading || question.trim().length === 0}>
              {loading ? 'Investigating...' : 'Ask'}
            </button>
          </form>
        </>
      )}

      {error !== null ? (
        <div className="gap-box" style={{ borderColor: '#7f1d2d', background: '#3b1219', color: '#ff8e9e' }}>
          {error}
        </div>
      ) : null}

      {history.map((item, idx) => (
        <div key={String(idx) + '-' + item.question} className="investigation-card">
          <div className="investigation-header">
            <strong>{item.question}</strong>
            <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap' }}>
              <span className={'badge ' + (item.mode === 'llm' ? 'badge-application' : 'badge-low')}>
                {item.mode === 'llm' ? 'LLM' : 'Deterministic'}
              </span>
              <span className={'badge badge-' + item.confidence}>{item.confidence}</span>
            </div>
          </div>

          <p style={{ margin: '10px 0', lineHeight: 1.55, fontSize: '14px' }}>{item.answer}</p>

          {item.providerNote !== undefined ? (
            <div className="muted" style={{ marginBottom: '10px' }}>
              {item.providerNote}
            </div>
          ) : null}

          {item.claims.length > 0 ? (
            <div className="claims-list">
              {item.claims.map((claim, claimIdx) => (
                <div key={claimIdx} className="claim-item">
                  <div style={{ display: 'flex', gap: '6px', marginBottom: '4px', flexWrap: 'wrap' }}>
                    <span className="badge badge-not_detected">{claim.tier.replace('_', ' ')}</span>
                    <span className={'badge badge-' + claim.evidenceLevel}>{claim.evidenceLevel}</span>
                  </div>
                  <div style={{ fontSize: '13px', lineHeight: 1.45 }}>{claim.statement}</div>
                  {claim.citations.length > 0 ? (
                    <div className="muted mono" style={{ marginTop: '4px' }}>
                      Citations: {claim.citations.join(', ')}
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          ) : null}

          {item.visibilityGaps.length > 0 ? (
            <div className="gap-box">
              <strong>Visibility Gaps</strong>
              <ul>
                {item.visibilityGaps.map((gap, gapIdx) => (
                  <li key={gapIdx}>{gap}</li>
                ))}
              </ul>
            </div>
          ) : null}

          {item.followUpQuestions.length > 0 ? (
            <div className="chip-row" style={{ marginTop: '12px', marginBottom: 0 }}>
              {item.followUpQuestions.map((followUp) => (
                <button
                  key={followUp}
                  type="button"
                  className="prompt-chip"
                  disabled={loading}
                  onClick={(): void => {
                    void askQuestion(followUp);
                  }}
                >
                  {followUp}
                </button>
              ))}
            </div>
          ) : null}
        </div>
      ))}
    </section>
  );
}
