import { useEffect, useState, useCallback } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth.jsx';

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const SCORE_COLOR = (score) =>
  score < 50 ? 'var(--sev-critical)' : score < 75 ? 'var(--sev-high)' : 'var(--ok)';

function ScoreRing({ score }) {
  const radius = 46;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - score / 100);
  return (
    <div className="score-ring">
      <svg width="108" height="108" viewBox="0 0 108 108">
        <circle cx="54" cy="54" r={radius} fill="none" stroke="var(--border)" strokeWidth="10" />
        <circle
          cx="54"
          cy="54"
          r={radius}
          fill="none"
          stroke={SCORE_COLOR(score)}
          strokeWidth="10"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          strokeLinecap="round"
        />
      </svg>
      <div className="score-num">{score}</div>
    </div>
  );
}

export default function Dashboard() {
  const [summary, setSummary] = useState(null);
  const [error, setError] = useState('');
  const [running, setRunning] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const { hasRole } = useAuth();

  const load = useCallback(async () => {
    try {
      setSummary(await api.dashboardSummary());
      setError('');
    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    load();
  }, [load]);

  async function handleRun() {
    setRunning(true);
    setError('');
    try {
      await api.runAssessment();
      await load();
    } catch (err) {
      setError(err.message);
    } finally {
      setRunning(false);
    }
  }

  async function handleDownload() {
    setDownloading(true);
    try {
      await api.downloadPdfReport();
    } catch (err) {
      setError(err.message);
    } finally {
      setDownloading(false);
    }
  }

  if (error && !summary) {
    return (
      <div className="main">
        <div className="empty-state">{error}</div>
      </div>
    );
  }
  if (!summary) {
    return (
      <div className="main">
        <div className="empty-state">Loading…</div>
      </div>
    );
  }

  const { object_counts, security_score, findings_by_severity, findings_by_category, top_risky_objects, domain } =
    summary;

  return (
    <div className="main">
      <div className="page-header">
        <div>
          <h1>Dashboard</h1>
          <p>
            {domain.name || 'No domain enumerated yet'}
            {domain.last_enumerated_at &&
              ` — last enumerated ${new Date(domain.last_enumerated_at).toLocaleString()}`}
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {hasRole('SECURITY_ANALYST') && (
            <button type="button" onClick={handleRun} disabled={running}>
              {running ? 'Running assessment…' : 'Run assessment'}
            </button>
          )}
          <button type="button" className="secondary" onClick={handleDownload} disabled={downloading}>
            {downloading ? 'Preparing PDF…' : 'Download PDF report'}
          </button>
        </div>
      </div>

      {error && <div className="login-error" style={{ marginBottom: 16 }}>{error}</div>}

      <div className="grid grid-4" style={{ marginBottom: 16 }}>
        <div className="card">
          <div className="card-label">Users</div>
          <div className="card-value">{object_counts.users}</div>
        </div>
        <div className="card">
          <div className="card-label">Computers</div>
          <div className="card-value">{object_counts.computers}</div>
        </div>
        <div className="card">
          <div className="card-label">Service accounts</div>
          <div className="card-value">{object_counts.service_accounts}</div>
        </div>
        <div className="card">
          <div className="card-label">Privileged groups</div>
          <div className="card-value">{object_counts.privileged_groups}</div>
        </div>
      </div>

      <div className="grid grid-2" style={{ marginBottom: 16 }}>
        <div className="card">
          <div className="card-label">Security score</div>
          <div className="score-panel">
            <ScoreRing score={security_score.score} />
            <ul className="score-reasons">
              {security_score.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </div>
        </div>

        <div className="card">
          <div className="card-label">Open findings by severity</div>
          {SEVERITY_ORDER.filter((s) => findings_by_severity[s]).length === 0 ? (
            <div className="empty-state">No open findings.</div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 4 }}>
              {SEVERITY_ORDER.map((sev) => {
                const count = findings_by_severity[sev] || 0;
                if (!count) return null;
                const max = Math.max(...Object.values(findings_by_severity));
                return (
                  <div key={sev}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5, marginBottom: 4 }}>
                      <span className={`badge ${sev}`}>
                        <span className="badge-dot" />
                        {sev}
                      </span>
                      <span>{count}</span>
                    </div>
                    <div style={{ background: 'var(--panel-raised)', borderRadius: 4, height: 6 }}>
                      <div
                        style={{
                          width: `${(count / max) * 100}%`,
                          background: `var(--sev-${sev.toLowerCase()})`,
                          height: 6,
                          borderRadius: 4,
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-2">
        <div className="card">
          <div className="card-label">Open findings by category</div>
          {Object.keys(findings_by_category).length === 0 ? (
            <div className="empty-state">No open findings.</div>
          ) : (
            <table style={{ width: '100%', borderCollapse: 'collapse', marginTop: 6 }}>
              <tbody>
                {Object.entries(findings_by_category)
                  .sort((a, b) => b[1] - a[1])
                  .map(([cat, count]) => (
                    <tr key={cat} style={{ borderTop: '1px solid var(--border)' }}>
                      <td style={{ padding: '7px 0', fontSize: 13 }}>{cat.replaceAll('_', ' ')}</td>
                      <td style={{ padding: '7px 0', fontSize: 13, textAlign: 'right', color: 'var(--text-muted)' }}>
                        {count}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card">
          <div className="card-label">Top risky objects</div>
          {top_risky_objects.length === 0 ? (
            <div className="empty-state">No open findings.</div>
          ) : (
            <table style={{ width: '100%', borderCollapse: 'collapse', marginTop: 6 }}>
              <tbody>
                {top_risky_objects.map((o) => (
                  <tr key={o.name} style={{ borderTop: '1px solid var(--border)' }}>
                    <td style={{ padding: '7px 0', fontSize: 13, fontFamily: 'var(--font-mono)' }}>{o.name}</td>
                    <td style={{ padding: '7px 0', fontSize: 13, textAlign: 'right', color: 'var(--text-muted)' }}>
                      {o.finding_count} finding{o.finding_count === 1 ? '' : 's'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
