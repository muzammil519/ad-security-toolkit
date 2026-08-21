import { useEffect, useState } from 'react';
import { api } from '../lib/api';

export default function Groups() {
  const [groups, setGroups] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api.listGroups().then(setGroups).catch((err) => setError(err.message));
  }, []);

  return (
    <div className="main">
      <div className="page-header">
        <div>
          <h1>Groups</h1>
          <p>{groups ? `${groups.length} group${groups.length === 1 ? '' : 's'}` : ''}</p>
        </div>
      </div>

      {error && <div className="login-error">{error}</div>}

      {!groups ? (
        <div className="empty-state">Loading…</div>
      ) : groups.length === 0 ? (
        <div className="empty-state">No groups found. Run an assessment from the Dashboard first.</div>
      ) : (
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr style={{ textAlign: 'left', borderBottom: '1px solid var(--border)' }}>
              {['Name', 'Scope', 'Privileged', 'Members', 'Description'].map((h) => (
                <th key={h} style={{ padding: '8px 10px', fontSize: 11.5, color: 'var(--text-faint)', textTransform: 'uppercase', letterSpacing: 0.4 }}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {groups.map((g) => (
              <tr key={g.dn} style={{ borderBottom: '1px solid var(--border)' }}>
                <td style={{ padding: '8px 10px', fontFamily: 'var(--font-mono)', fontSize: 13 }}>{g.sam_account_name}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{g.scope}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>
                  {g.is_privileged_builtin ? (
                    <span className="badge CRITICAL"><span className="badge-dot" />Privileged</span>
                  ) : '—'}
                </td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{g.member_count}</td>
                <td style={{ padding: '8px 10px', fontSize: 12.5, color: 'var(--text-muted)' }}>{g.description || '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
