import { useEffect, useState } from 'react';
import { api, downloadReport } from '../api';
import type { CaseSummary, Graph, RunSummary } from '../types';
import { Badge } from '../components/Badge';
import { GraphView } from '../components/GraphView';

function fmtDate(value?: string): string {
  if (!value) return '—';
  try {
    return new Date(value).toLocaleString();
  } catch {
    return value;
  }
}

export function CasesPage({
  cases,
  initialCaseId,
  onRefresh,
  notify,
}: {
  cases: CaseSummary[];
  initialCaseId?: string | null;
  onRefresh: () => Promise<void>;
  notify: (message: string, tone?: string) => void;
}) {
  const [selected, setSelected] = useState<string | null>(initialCaseId || null);
  const [detail, setDetail] = useState<any>(null);
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [graph, setGraph] = useState<Graph | null>(null);
  const [notes, setNotes] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [note, setNote] = useState('');

  const open = async (id: string) => {
    setSelected(id);
    setLoading(true);
    try {
      const [caseDetail, caseRuns, caseGraph, caseNotes] = await Promise.all([
        api.caseDetail(id),
        api.caseRuns(id),
        api.caseGraph(id),
        api.caseNotes(id),
      ]);
      setDetail(caseDetail);
      setRuns(caseRuns.runs || []);
      setGraph(caseGraph);
      setNotes(caseNotes.notes || []);
    } catch (err: any) {
      notify(err?.message || String(err), 'bad');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (initialCaseId) open(initialCaseId);
  }, [initialCaseId]);

  const create = async (event: any) => {
    event.preventDefault();
    const form = event.target;
    try {
      const created = await api.createCase({
        name: form.elements.name.value.trim(),
        target: form.elements.target.value.trim(),
        description: form.elements.description.value.trim(),
      });
      notify(`Case created: ${created.id}`, 'ok');
      await onRefresh();
      open(created.id);
      form.reset();
    } catch (err: any) {
      notify(err?.message || String(err), 'bad');
    }
  };

  const addNote = async (event: any) => {
    event.preventDefault();
    if (!selected || !note.trim()) return;
    try {
      await api.addNote(selected, note.trim());
      setNote('');
      open(selected);
    } catch (err: any) {
      notify(err?.message || String(err), 'bad');
    }
  };

  return (
    <div className="split">
      <div className="card">
        <div className="card-head"><div><h2>Cases</h2><p>{cases.length} stored investigation(s).</p></div></div>
        <form className="card" style={{ background: 'var(--panel-2)', marginBottom: 14 }} onSubmit={create}>
          <div className="field"><label>Case name</label><input className="input" name="name" placeholder="ACME Q4" required /></div>
          <div className="grid grid-2">
            <div className="field"><label>Target</label><input className="input" name="target" placeholder="acme.com" /></div>
            <div className="field"><label>Description</label><input className="input" name="description" placeholder="optional" /></div>
          </div>
          <button className="btn btn-accent btn-sm" type="submit">Create case</button>
        </form>
        <div className="item-list">
          {cases.length ? cases.map((item) => (
            <div key={item.id} className={`item ${selected === item.id ? 'active' : ''}`} onClick={() => open(item.id)}>
              <div className="item-main"><strong>{item.name}</strong><span>{item.target || 'no target'} · {item.run_count || 0} run(s) · {item.entity_count || 0} entit(y/ies)</span></div>
              <Badge tone={item.finding_count ? 'amber' : 'jade'}>{item.finding_count || 0} findings</Badge>
            </div>
          )) : <div className="empty">No cases yet. Create one above.</div>}
        </div>
      </div>

      <div>
        {loading && <div className="card"><div className="loading-row"><span className="spinner" />Loading case…</div></div>}
        {!loading && !detail && <div className="empty">Select a case to open its evidence.</div>}
        {!loading && detail && (
          <div className="card">
            <div className="card-head">
              <div><h2>{detail.name}</h2><p>{detail.target || 'no target'} · created {fmtDate(detail.created_at)}</p></div>
              <div className="row">
                {['md', 'html', 'json', 'csv', 'stix', 'misp', 'pdf'].map((format) => (
                  <button key={format} className="btn btn-sm" onClick={() => downloadReport(detail.id, format).catch((err) => notify(err.message, 'bad'))}>{format.toUpperCase()}</button>
                ))}
              </div>
            </div>
            <div className="grid grid-3" style={{ marginBottom: 14 }}>
              <div className="stat"><b>{detail.run_count || 0}</b><span>Runs</span></div>
              <div className="stat"><b>{detail.entity_count || 0}</b><span>Entities</span></div>
              <div className="stat"><b>{detail.finding_count || 0}</b><span>Findings</span></div>
            </div>
            <h3 className="section-title">Evidence graph</h3>
            {graph ? <GraphView graph={graph} /> : <div className="empty">No graph yet.</div>}
            <div className="hr" />
            <h3 className="section-title">Runs</h3>
            <table className="table">
              <thead><tr><th>Run</th><th>Tool</th><th>Status</th><th>Risk</th><th>Target</th></tr></thead>
              <tbody>
                {runs.length ? runs.map((run) => (
                  <tr key={run.id}><td><code>{run.id}</code></td><td>{run.tool}</td><td>{run.status}</td><td>{run.risk_score}</td><td>{run.target}</td></tr>
                )) : <tr><td colSpan={5} className="muted">No runs yet. Run a tool with this case id.</td></tr>}
              </tbody>
            </table>
            <div className="hr" />
            <h3 className="section-title">Notes</h3>
            <div className="item-list">
              {notes.length ? notes.map((item) => (
                <div className="item" key={item.id}><div className="item-main"><strong>{item.body}</strong><span>{fmtDate(item.created_at)}</span></div></div>
              )) : <div className="muted small">No notes.</div>}
            </div>
            <form className="row" style={{ marginTop: 10 }} onSubmit={addNote}>
              <input className="input" value={note} onChange={(event) => setNote(event.target.value)} placeholder="Add an analyst note…" style={{ flex: 1 }} />
              <button className="btn btn-sm" type="submit">Add note</button>
            </form>
          </div>
        )}
      </div>
    </div>
  );
}
