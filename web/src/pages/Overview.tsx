import { useMemo, useState } from 'react';
import { api } from '../api';
import type { CaseSummary, Health, ToolSpec, Envelope } from '../types';
import { Badge } from '../components/Badge';
import { ResultView } from '../components/ResultView';
import { packMeta } from '../lib/packs';

function pickRoute(value: string): { id: string; pack: string; label: string } {
  const target = value.trim();
  if (/^0x[a-fA-F0-9]{40}$/.test(target)) return { id: 'wallet_clustering', pack: 'blockchain', label: 'EVM wallet' };
  if (/^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,80}$/.test(target)) return { id: 'btc_trace', pack: 'blockchain', label: 'Bitcoin address' };
  if (/\.eth$/i.test(target)) return { id: 'ens_lookup', pack: 'blockchain', label: 'ENS name' };
  if (/^CVE-\d{4}-\d{4,7}$/i.test(target)) return { id: 'kev_epss_watch', pack: 'threat', label: 'CVE' };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(target)) return { id: 'ip_intel', pack: 'network', label: 'IP address' };
  if (/^@[A-Za-z0-9_.-]+$/.test(target)) return { id: 'github_identity', pack: 'identity', label: 'GitHub handle' };
  if (target.includes('@')) return { id: 'email_account_map', pack: 'identity', label: 'Email' };
  return { id: 'domain_investigation', pack: 'workflow', label: 'Domain workflow' };
}

export function OverviewPage({
  health,
  cases,
  tools,
  packCounts,
  onNavigate,
  onOpenCase,
  onOpenTool,
  onOpenPack,
}: {
  health: Health | null;
  cases: CaseSummary[];
  tools: ToolSpec[];
  packCounts: [string, number][];
  onNavigate: (view: string) => void;
  onOpenCase: (id: string) => void;
  onOpenTool: (id: string, pack?: string) => void;
  onOpenPack: (pack: string) => void;
}) {
  const [target, setTarget] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<Envelope | null>(null);

  const featured = useMemo(
    () =>
      ['domain_investigation', 'person_investigation', 'attack_surface', 'js_recon', 'email_auth_audit', 'token_security', 'image_forensics', 'flight_radar']
        .map((id) => tools.find((tool) => tool.id === id))
        .filter(Boolean) as ToolSpec[],
    [tools],
  );

  const route = pickRoute(target);

  const run = async () => {
    if (!target.trim()) return;
    setLoading(true);
    setError('');
    try {
      const response = await api.runTool(route.id, { target: target.trim() });
      setResult(response);
    } catch (err: any) {
      setError(err?.message || String(err));
    } finally {
      setLoading(false);
    }
  };

  const native = tools.length ? tools.length - (health?.tools.legacy || 0) : 98;

  return (
    <div className="dashboard">
      <section className="hero-dashboard">
        <div className="hero-copy">
          <div className="hero-kicker"><span /> Unified intelligence dashboard</div>
          <h2>Every signal.<br /><em>One command surface.</em></h2>
          <p>
            Run a complete passive investigation from a single target, then pivot into any of the
            158 engines — DNS, web posture, threat intel, identity, cloud, forensics and GEOINT.
          </p>
          <form
            className="hero-form"
            onSubmit={(event) => {
              event.preventDefault();
              run();
            }}
          >
            <div className="hero-input-wrap">
              <span className="hero-input-icon">⌖</span>
              <input className="input" value={target} onChange={(event) => setTarget(event.target.value)} placeholder="domain · IP · CVE · wallet · ENS · email · handle" />
            </div>
            <button className="btn btn-accent btn-hero" type="submit" disabled={loading}>
              {loading ? <><span className="spinner" /> Running</> : `Run ${route.label}`}
            </button>
          </form>
          <div className="hero-chips">
            <span className="hero-route">ROUTE · {route.id}</span>
            {['example.com', '8.8.8.8', 'vitalik.eth', 'CVE-2024-3400', '@torvalds'].map((sample) => (
              <button key={sample} type="button" className="hero-chip" onClick={() => setTarget(sample)}>{sample}</button>
            ))}
          </div>
          {error && <div className="auth-warning" style={{ marginTop: 14 }}>{error}</div>}
        </div>
        <div className="hero-visual" aria-hidden="true">
          <div className="orbit orbit-1" />
          <div className="orbit orbit-2" />
          <div className="orbit orbit-3" />
          <div className="hero-core">
            <span className="hero-core-value">{health?.tools.total || 158}</span>
            <span className="hero-core-label">ENGINES</span>
          </div>
          <div className="hero-orbit-chip chip-a">KEYLESS <b>{health?.tools.keyless || 157}</b></div>
          <div className="hero-orbit-chip chip-b">PACKS <b>{health?.tools.packs || 16}</b></div>
          <div className="hero-orbit-chip chip-c">LOCAL <b>{health?.tools.local || 25}</b></div>
        </div>
      </section>

      {result && (
        <section className="card hero-result">
          <div className="card-head">
            <div><h2>Investigation result</h2><p>Routed engine · {result.tool}</p></div>
            <button className="btn btn-sm" onClick={() => setResult(null)}>Clear</button>
          </div>
          <ResultView result={result} />
        </section>
      )}

      <section className="kpi-grid">
        <Kpi icon="⌘" value={health?.tools.total || 158} label="Registered tools" hint={`${native} native · ${health?.tools.legacy || 60} adapted`} tone="jade" />
        <Kpi icon="◇" value={health?.tools.keyless || 157} label="Keyless engines" hint="No API key required for baseline runs" tone="champagne" />
        <Kpi icon="▦" value={health?.tools.packs || 16} label="Intelligence packs" hint="Network · web · identity · threat · GEOINT" tone="ice" />
        <Kpi icon="∿" value={health ? `${Math.round(health.runtime.error_rate * 100)}%` : '0%'} label="Runtime error rate" hint={`${health?.runtime.total_runs || 0} runs in this session`} tone="violet" />
      </section>

      <section className="card pack-overview">
        <div className="card-head">
          <div><h2>Tool packs</h2><p>Everything is grouped so the catalog stays readable as it grows.</p></div>
          <button className="btn btn-sm" onClick={() => onNavigate('tools')}>Open all tools</button>
        </div>
        <div className="pack-grid">
          {packCounts.map(([pack, count]) => {
            const meta = packMeta(pack);
            return (
              <button key={pack} className="pack-card" onClick={() => onOpenPack(pack)}>
                <div className={`pack-glyph tone-${meta.tone}`}>{meta.icon}</div>
                <div className="pack-card-copy">
                  <strong>{meta.label}</strong>
                  <span>{meta.blurb}</span>
                </div>
                <div className="pack-card-tail">
                  <b>{count}</b>
                  <small>tools</small>
                </div>
              </button>
            );
          })}
        </div>
      </section>

      <div className="split">
        <section className="card">
          <div className="card-head">
            <div><h2>Recent cases</h2><p>Local investigations, evidence and reports.</p></div>
            <button className="btn btn-sm" onClick={() => onNavigate('cases')}>Open cases</button>
          </div>
          <div className="item-list">
            {cases.length ? cases.slice(0, 6).map((item) => (
              <div className="item" key={item.id} onClick={() => onOpenCase(item.id)}>
                <div className="item-main">
                  <strong>{item.name}</strong>
                  <span>{item.target || 'no target'} · {item.run_count || 0} run(s) · {item.entity_count || 0} entities</span>
                </div>
                <Badge tone={item.finding_count ? 'amber' : 'jade'}>{item.finding_count || 0} findings</Badge>
              </div>
            )) : <div className="empty">No cases yet. Create one from the Cases page.</div>}
          </div>
        </section>

        <section className="card">
          <div className="card-head">
            <div><h2>Start here</h2><p>High-signal workflows and engines.</p></div>
            <button className="btn btn-sm" onClick={() => onNavigate('tools')}>Browse catalog</button>
          </div>
          <div className="quick-grid">
            {featured.map((tool) => {
              const meta = packMeta(tool.pack);
              return (
                <button key={tool.id} className="quick-card" onClick={() => onOpenTool(tool.id, tool.pack)}>
                  <span className={`pack-glyph tone-${meta.tone}`}>{meta.icon}</span>
                  <span><strong>{tool.name}</strong><small>{meta.label} · {tool.mode}</small></span>
                  <em>→</em>
                </button>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
}

function Kpi({
  icon,
  value,
  label,
  hint,
  tone,
}: {
  icon: string;
  value: string | number;
  label: string;
  hint: string;
  tone: string;
}) {
  return (
    <div className="kpi">
      <div className={`kpi-icon tone-${tone}`}>{icon}</div>
      <div className="kpi-copy">
        <b>{value ?? '—'}</b>
        <span>{label}</span>
        <small>{hint}</small>
      </div>
    </div>
  );
}
