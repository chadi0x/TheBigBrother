import type { Health, Source } from '../types';
import { Badge } from '../components/Badge';

export function SourcesPage({ sources, health }: { sources: Source[]; health: Health | null }) {
  return (
    <div className="card">
      <div className="card-head">
        <div><h2>Sources</h2><p>{sources.length} upstream providers · keyless-first</p></div>
      </div>
      <div className="grid grid-4" style={{ marginBottom: 14 }}>
        <div className="stat"><b>{health?.runtime.total_runs || 0}</b><span>Tool runs</span></div>
        <div className="stat"><b>{health?.runtime.total_errors || 0}</b><span>Errors</span></div>
        <div className="stat"><b>{health?.runtime ? `${Math.round(health.runtime.error_rate * 100)}%` : '—'}</b><span>Error rate</span></div>
        <div className="stat"><b>{sources.length}</b><span>Registered</span></div>
      </div>
      <table className="table">
        <thead><tr><th>Source</th><th>Auth</th><th>Mode</th><th>Used by</th><th>Rate limit</th></tr></thead>
        <tbody>
          {sources.map((source) => (
            <tr key={source.id}>
              <td><strong>{source.name}</strong><br /><code>{source.id}</code></td>
              <td><Badge tone={source.auth === 'none' ? 'jade' : 'champagne'}>{source.auth}</Badge></td>
              <td>{source.mode}</td>
              <td>{source.used_by?.join(', ')}</td>
              <td className="muted">{source.rate_limit || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
