import { useEffect, useState } from 'react';
import { api } from '../api';
import type { ToolSpec, Watchlist, WatchSnapshot } from '../types';
import { Badge } from '../components/Badge';

function fmtDate(value?: string): string {
  if (!value) return '—';
  try {
    return new Date(value).toLocaleString();
  } catch {
    return value;
  }
}

export function WatchlistsPage({
  tools,
  watchlists,
  initialWatchId,
  onRefresh,
  notify,
}: {
  tools: ToolSpec[];
  watchlists: Watchlist[];
  initialWatchId?: string | null;
  onRefresh: () => Promise<void>;
  notify: (message: string, tone?: string) => void;
}) {
  const [selected, setSelected] = useState<string | null>(initialWatchId || null);
  const [detail, setDetail] = useState<Watchlist | null>(null);
  const [history, setHistory] = useState<WatchSnapshot[]>([]);

  const open = async (id: string) => {
    setSelected(id);
    try {
      const [watchlist, snapshots] = await Promise.all([api.watchlist(id), api.watchHistory(id)]);
      setDetail(watchlist);
      setHistory(snapshots.snapshots || []);
    } catch (err: any) {
      notify(err?.message || String(err), 'bad');
    }
  };

  useEffect(() => {
    if (initialWatchId) open(initialWatchId);
  }, [initialWatchId]);

  const create = async (event: any) => {
    event.preventDefault();
    const form = event.target;
    const channel = form.elements.channels.value.trim();
    try {
      const created = await api.createWatchlist({
        name: form.elements.name.value.trim(),
        tool: form.elements.tool.value,
        target: form.elements.target.value.trim(),
        interval_seconds: Number(form.elements.interval.value),
        channels: channel ? [channel] : [],
      });
      notify(`Watchlist created: ${created.id}`, 'ok');
      await onRefresh();
      open(created.id);
      form.reset();
    } catch (err: any) {
      notify(err?.message || String(err), 'bad');
    }
  };

  const run = async () => {
    if (!selected) return;
    try {
      const result = await api.runWatchlist(selected);
      notify(result.diff?.summary || 'Watchlist ran.', 'ok');
      await onRefresh();
      open(selected);
    } catch (err: any) {
      notify(err?.message || String(err), 'bad');
    }
  };

  const remove = async () => {
    if (!selected || !confirm('Delete this watchlist and its snapshots?')) return;
    try {
      await api.deleteWatchlist(selected);
      setSelected(null);
      setDetail(null);
      setHistory([]);
      await onRefresh();
      notify('Watchlist deleted.', 'ok');
    } catch (err: any) {
      notify(err?.message || String(err), 'bad');
    }
  };

  const safeTools = tools.filter((tool) => !tool.requires_authorization).sort((a, b) => a.id.localeCompare(b.id));

  return (
    <div className="split">
      <div className="card">
        <div className="card-head"><div><h2>Watchlists</h2><p>{watchlists.length} monitor(s) · snapshots + diffs.</p></div></div>
        <form className="card" style={{ background: 'var(--panel-2)', marginBottom: 14 }} onSubmit={create}>
          <div className="field"><label>Name</label><input className="input" name="name" placeholder="ACME DNS watch" required /></div>
          <div className="grid grid-2">
            <div className="field"><label>Tool</label><select name="tool">{safeTools.map((tool) => <option key={tool.id} value={tool.id}>{tool.name}</option>)}</select></div>
            <div className="field"><label>Target</label><input className="input" name="target" placeholder="acme.com" required /></div>
          </div>
          <div className="grid grid-2">
            <div className="field"><label>Interval</label><select name="interval"><option value="3600">1 hour</option><option value="21600" selected>6 hours</option><option value="86400">24 hours</option><option value="604800">7 days</option></select></div>
            <div className="field"><label>Webhook (optional)</label><input className="input" name="channels" placeholder="https://hooks.slack.com/..." /></div>
          </div>
          <button className="btn btn-accent btn-sm" type="submit">Create watchlist</button>
        </form>
        <div className="item-list">
          {watchlists.length ? watchlists.map((item) => (
            <div key={item.id} className={`item ${selected === item.id ? 'active' : ''}`} onClick={() => open(item.id)}>
              <div className="item-main"><strong>{item.name}</strong><span>{item.tool} · {item.target} · every {item.interval_seconds}s</span></div>
              <Badge tone={item.enabled ? 'jade' : 'red'}>{item.enabled ? 'on' : 'off'}</Badge>
            </div>
          )) : <div className="empty">No watchlists yet. Create one above.</div>}
        </div>
      </div>

      <div>
        {!detail && <div className="empty">Select a watchlist to inspect diffs.</div>}
        {detail && (
          <div className="card">
            <div className="card-head">
              <div><h2>{detail.name}</h2><p>{detail.tool} → {detail.target}</p></div>
              <div className="row"><button className="btn btn-accent btn-sm" onClick={run}>Run now</button><button className="btn btn-danger btn-sm" onClick={remove}>Delete</button></div>
            </div>
            <div className="grid grid-3" style={{ marginBottom: 14 }}>
              <div className="stat"><b>{detail.snapshot_count || 0}</b><span>Snapshots</span></div>
              <div className="stat"><b>{detail.last_status || '—'}</b><span>Last status</span></div>
              <div className="stat"><b>{detail.last_run_at ? fmtDate(detail.last_run_at) : 'never'}</b><span>Last run</span></div>
            </div>
            <h3 className="section-title">History</h3>
            <table className="table">
              <thead><tr><th>Snapshot</th><th>Created</th><th>Summary</th><th>Risk Δ</th></tr></thead>
              <tbody>
                {history.length ? history.map((snapshot) => (
                  <tr key={snapshot.id}>
                    <td><code>{snapshot.id}</code></td>
                    <td>{fmtDate(snapshot.created_at)}</td>
                    <td>{snapshot.diff?.summary || ''}</td>
                    <td>{snapshot.diff?.risk_before ?? '—'} → {snapshot.diff?.risk_after ?? '—'}</td>
                  </tr>
                )) : <tr><td colSpan={4} className="muted">No snapshots yet. Run it now.</td></tr>}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
