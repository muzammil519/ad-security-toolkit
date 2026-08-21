import { useEffect, useState, useCallback } from 'react';
import { api } from '../lib/api';
import { useAuth } from '../lib/auth.jsx';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const CATEGORIES = [
  'PRIVILEGE', 'ACL', 'DELEGATION', 'KERBEROS', 'PASSWORD_POLICY',
  'STALE_ACCOUNT', 'ATTACK_PATH',
];
const STATUSES = ['OPEN', 'IN_REVIEW', 'ACCEPTED_RISK', 'REMEDIATED', 'FALSE_POSITIVE'];

export default function Findings() {
  const [findings, setFindings] = useState([]);
  const [filters, setFilters] = useState({ severity: '', category: '', status: '' });
  const [expandedId, setExpandedId] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState(null);
  const { hasRole } = useAuth();

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setFindings(await api.listFindings(filters));
      setError('');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    load();
  }, [load]);

  async function handleStatusChange(id, status) {
    setBusyId(id);
    try {
      const updated = await api.updateFindingStatus(id, status, `Set to ${status} via dashboard`);
      setFindings((prev) => prev.map((f) => (f.id === id ? updated : f)));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="main">
      <div className="page-header">
        <div>
          <h1>Findings</h1>
          <p>{findings.length} finding{findings.length === 1 ? '' : 's'} matching current filters</p>
        </div>
      </div>

      <div className="filters">
        <select value={filters.severity} onChange={(e) => setFilters((f) => ({ ...f, severity: e.target.value }))}>
          <option value="">All severities</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>{s}</option>
          ))}
        </select>
        <select value={filters.category} onChange={(e) => setFilters((f) => ({ ...f, category: e.target.value }))}>
          <option value="">All categories</option>
          {CATEGORIES.map((c) => (
            <option key={c} value={c}>{c.replaceAll('_', ' ')}</option>
          ))}
        </select>
        <select value={filters.status} onChange={(e) => setFilters((f) => ({ ...f, status: e.target.value }))}>
          <option value="">All statuses</option>
          {STATUSES.map((s) => (
            <option key={s} value={s}>{s.replaceAll('_', ' ')}</option>
          ))}
        </select>
      </div>

      {error && <div className="login-error" style={{ marginBottom: 12 }}>{error}</div>}

      {loading ? (
        <div className="empty-state">Loading…</div>
      ) : findings.length === 0 ? (
        <div className="empty-state">
          No findings match these filters. If you haven't run an assessment yet, go to the Dashboard first.
        </div>
      ) : (
        findings.map((f) => {
          const expanded = expandedId === f.id;
          return (
            <div key={f.id} className="finding-row" onClick={() => setExpandedId(expanded ? null : f.id)}>
              <div className="finding-row-head">
                <div>
                  <div className="finding-title">{f.title}</div>
                  <div className="finding-meta">{f.affected_object_name} · {f.category.replaceAll('_', ' ')}</div>
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <span className="status-pill">{f.status.replaceAll('_', ' ')}</span>
                  <span className={`badge ${f.severity}`}>
                    <span className="badge-dot" />
                    {f.severity}
                  </span>
                </div>
              </div>

              {expanded && (
                <dl className="finding-detail" onClick={(e) => e.stopPropagation()}>
                  <dt>Evidence</dt>
                  <dd>{f.evidence}</dd>
                  <dt>Why it matters</dt>
                  <dd>{f.risk_explanation}</dd>
                  <dt>Business impact</dt>
                  <dd>{f.business_impact}</dd>
                  <dt>Recommendation</dt>
                  <dd>{f.recommendation}</dd>
                  <dt>Object</dt>
                  <dd className="mono">{f.affected_object_dn}</dd>
                  <dt>Detected</dt>
                  <dd className="mono">
                    First: {new Date(f.first_detected_at).toLocaleString()} · Last:{' '}
                    {new Date(f.last_detected_at).toLocaleString()}
                  </dd>
                  {f.status_note && (
                    <>
                      <dt>Status note</dt>
                      <dd>{f.status_note} {f.reviewed_by && `— ${f.reviewed_by}`}</dd>
                    </>
                  )}

                  {hasRole('SECURITY_ANALYST') && (
                    <div className="status-actions">
                      {STATUSES.filter((s) => s !== f.status).map((s) => (
                        <button
                          key={s}
                          type="button"
                          className="secondary"
                          disabled={busyId === f.id}
                          onClick={() => handleStatusChange(f.id, s)}
                        >
                          Mark {s.replaceAll('_', ' ')}
                        </button>
                      ))}
                    </div>
                  )}
                </dl>
              )}
            </div>
          );
        })
      )}
    </div>
  );
}
