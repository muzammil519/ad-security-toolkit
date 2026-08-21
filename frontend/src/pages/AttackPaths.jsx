import { useEffect, useState } from 'react';
import { api } from '../lib/api';

export default function AttackPaths() {
  const [paths, setPaths] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    api.attackPaths().then(setPaths).catch((err) => setError(err.message));
  }, []);

  return (
    <div className="main">
      <div className="page-header">
        <div>
          <h1>Attack paths</h1>
          <p>Multi-hop chains of group membership and permissions reaching a privileged group. Analysis only — nothing here is exploited.</p>
        </div>
      </div>

      {error && <div className="login-error">{error}</div>}

      {!paths ? (
        <div className="empty-state">Loading…</div>
      ) : paths.length === 0 ? (
        <div className="empty-state">
          No multi-hop attack paths found. Direct privileged-group memberships are reported on the Findings page instead.
        </div>
      ) : (
        paths.map((p, i) => (
          <div key={i} className="path-card">
            <div className="finding-row-head">
              <div className="finding-title">{p.start_label} → {p.target_label}</div>
              <span className={`badge ${p.risk}`}>
                <span className="badge-dot" />
                {p.risk}
              </span>
            </div>
            <div className="path-chain">
              <span className="path-node">{p.start_label}</span>
              {p.hops.map((h, j) => (
                <span key={j} style={{ display: 'contents' }}>
                  <span className="path-edge">— {h.relationship} →</span>
                  <span className="path-node">{h.to_label}</span>
                </span>
              ))}
            </div>
          </div>
        ))
      )}
    </div>
  );
}
