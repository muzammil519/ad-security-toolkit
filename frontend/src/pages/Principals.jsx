import { useEffect, useState, useCallback } from 'react';
import { api } from '../lib/api';

const TYPES = [
  { value: '', label: 'All' },
  { value: 'user', label: 'Users' },
  { value: 'computer', label: 'Computers' },
  { value: 'service_account', label: 'Service accounts' },
];

export default function Principals() {
  const [type, setType] = useState('');
  const [principals, setPrincipals] = useState([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setPrincipals(await api.listPrincipals(type || undefined));
      setError('');
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [type]);

  useEffect(() => {
    load();
  }, [load]);

  return (
    <div className="main">
      <div className="page-header">
        <div>
          <h1>Users &amp; computers</h1>
          <p>{principals.length} object{principals.length === 1 ? '' : 's'}</p>
        </div>
      </div>

      <div className="filters">
        {TYPES.map((t) => (
          <button
            key={t.value}
            type="button"
            className={type === t.value ? undefined : 'secondary'}
            onClick={() => setType(t.value)}
          >
            {t.label}
          </button>
        ))}
      </div>

      {error && <div className="login-error">{error}</div>}

      {loading ? (
        <div className="empty-state">Loading…</div>
      ) : principals.length === 0 ? (
        <div className="empty-state">No objects found. Run an assessment from the Dashboard first.</div>
      ) : (
        <table style={{ width: '100%', borderCollapse: 'collapse' }}>
          <thead>
            <tr style={{ textAlign: 'left', borderBottom: '1px solid var(--border)' }}>
              {['Name', 'Type', 'Enabled', 'Password never expires', 'Unconstrained delegation', 'Effectively privileged'].map((h) => (
                <th key={h} style={{ padding: '8px 10px', fontSize: 11.5, color: 'var(--text-faint)', textTransform: 'uppercase', letterSpacing: 0.4 }}>
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {principals.map((p) => (
              <tr key={p.dn} style={{ borderBottom: '1px solid var(--border)' }}>
                <td style={{ padding: '8px 10px', fontFamily: 'var(--font-mono)', fontSize: 13 }}>{p.sam_account_name}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{p.object_type.replaceAll('_', ' ')}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{p.enabled ? 'Yes' : 'No'}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{p.password_never_expires ? 'Yes' : '—'}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>{p.trusted_for_delegation ? 'Yes' : '—'}</td>
                <td style={{ padding: '8px 10px', fontSize: 13 }}>
                  {p.effectively_privileged ? (
                    <span className="badge HIGH"><span className="badge-dot" />Yes</span>
                  ) : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
