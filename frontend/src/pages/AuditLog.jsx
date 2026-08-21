import { useEffect, useState } from 'react';
import { api } from '../lib/api';

export default function AuditLog() {
  const [entries, setEntries] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api.auditLog().then(setEntries).catch((err) => setError(err.message));
  }, []);

  return (
    <div className="main">
      <div className="page-header">
        <div>
          <h1>Audit log</h1>
          <p>Administrative actions: scans, status changes, report downloads, logins.</p>
        </div>
      </div>

      {error && <div className="login-error">{error}</div>}

      {!entries ? (
        <div className="empty-state">Loading…</div>
      ) : entries.length === 0 ? (
        <div className="empty-state">No audit events yet.</div>
      ) : (
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr style={{ textAlign: 'left', borderBottom: '1px solid var(--border)' }}>
              {['Time', 'User', 'Action', 'Target', 'Result', 'Detail'].map((h) => (
                <th key={h} style={{ padding: '8px 10px', fontSize: 11.5, color: 'var(--text-faint)', textTransform: 'uppercase', letterSpacing: 0.4 }}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {entries.map((e, i) => (
              <tr key={i} style={{ borderBottom: '1px solid var(--border)' }}>
                <td style={{ padding: '8px 10px', fontSize: 12.5, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)' }}>
                  {new Date(e.timestamp).toLocaleString()}
                </td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{e.username}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{e.action}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{e.target || '—'}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{e.result}</td>
                <td style={{ padding: '8px 10px', fontSize: 12.5, color: 'var(--text-muted)' }}>{e.detail || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
