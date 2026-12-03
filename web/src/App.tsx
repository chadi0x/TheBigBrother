import { useCallback, useEffect, useMemo, useState } from 'react';
import { api, getApiKey, setApiKey } from './api';
import type { CaseSummary, Health, Source, ToolSpec, Watchlist } from './types';
import { OverviewPage } from './pages/Overview';
import { ToolsPage } from './pages/Tools';
import { CasesPage } from './pages/Cases';
import { WatchlistsPage } from './pages/Watchlists';
import { SourcesPage } from './pages/Sources';
import { CommandPalette } from './components/CommandPalette';
import { packMeta, packRank } from './lib/packs';

type View = 'overview' | 'tools' | 'cases' | 'watchlists' | 'sources';

const VIEW_META: Record<View, [string, string]> = {
  overview: ['Command Center', 'One dashboard for every VX.2 engine, case and source.'],
  tools: ['Tool Catalog', 'All 158 engines, organized by pack and ready to run.'],
  cases: ['Cases', 'Persistent investigations, evidence graph and reports.'],
  watchlists: ['Watchlists', 'Scheduled checks, snapshots, diffs and alerts.'],
  sources: ['Sources', 'Upstream providers, auth model and runtime health.'],
};

const NAV: { id: View; icon: string; label: string }[] = [
  { id: 'overview', icon: '◈', label: 'Command Center' },
  { id: 'tools', icon: '⌘', label: 'Tool Catalog' },
  { id: 'cases', icon: '▣', label: 'Cases' },
  { id: 'watchlists', icon: '◉', label: 'Watchlists' },
  { id: 'sources', icon: '⇄', label: 'Sources' },
];

export default function App() {
  const [view, setView] = useState<View>('overview');
  const [health, setHealth] = useState<Health | null>(null);
  const [tools, setTools] = useState<ToolSpec[]>([]);
  const [cases, setCases] = useState<CaseSummary[]>([]);
  const [watchlists, setWatchlists] = useState<Watchlist[]>([]);
  const [sources, setSources] = useState<Source[]>([]);
  const [apiKey, setApiKeyState] = useState(getApiKey());
  const [toast, setToast] = useState<{ message: string; tone: string } | null>(null);
  const [selectedCaseId, setSelectedCaseId] = useState<string | null>(null);
  const [selectedWatchId, setSelectedWatchId] = useState<string | null>(null);
  const [selectedToolId, setSelectedToolId] = useState<string | null>(null);
  const [packFilter, setPackFilter] = useState('all');
  const [paletteOpen, setPaletteOpen] = useState(false);

  const notify = useCallback((message: string, tone = '') => {
    setToast({ message, tone });
    setTimeout(() => setToast(null), 4200);
  }, []);

  const loadAll = useCallback(async () => {
    try {
      const [healthPayload, toolPayload, casePayload, watchPayload, sourcePayload] = await Promise.all([
        api.health(),
        api.tools(),
        api.cases(),
        api.watchlists(),
        api.sources(),
      ]);
      setHealth(healthPayload);
      setTools(toolPayload.tools || []);
      setCases(casePayload.cases || []);
      setWatchlists(watchPayload.watchlists || []);
      setSources(sourcePayload.sources || []);
    } catch (error: any) {
      notify(error?.message || String(error), 'bad');
    }
  }, [notify]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setPaletteOpen((value) => !value);
      }
      if (event.key === 'Escape') setPaletteOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const packCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const tool of tools) counts[tool.pack] = (counts[tool.pack] || 0) + 1;
    return Object.entries(counts).sort((a, b) => packRank(a[0]) - packRank(b[0]));
  }, [tools]);

  const navigate = (next: string) => setView(next as View);

  const openCase = (id: string) => {
    setSelectedCaseId(id);
    setView('cases');
  };

  const openTool = (id: string, pack?: string) => {
    setSelectedToolId(id);
    if (pack) setPackFilter(pack);
    setView('tools');
  };

  const openWatch = (id: string) => {
    setSelectedWatchId(id);
    setView('watchlists');
  };

  const openPack = (pack: string) => {
    setPackFilter(pack);
    setSelectedToolId(null);
    setView('tools');
  };

  const saveKey = (value: string) => {
    setApiKeyState(value);
    setApiKey(value.trim());
    loadAll();
    notify(value.trim() ? 'API key saved locally.' : 'API key cleared.', 'ok');
  };

  const [title, subtitle] = VIEW_META[view];
  const activePackLabel = packFilter === 'all' ? 'All packs' : packMeta(packFilter).label;

  return (
    <div className="app">
      <header className="masthead">
        <div className="masthead-left">
          <div className="brand">
            <div className="brand-mark">BB</div>
            <div className="brand-copy">
              <strong>THE BIG BROTHER</strong>
              <span>VX.3 // COMMAND</span>
            </div>
          </div>
          <span className="version-chip">VX.3</span>
          <span className={`live-chip ${health ? 'ok' : 'bad'}`}>
            <i />
            {health ? `${health.tools.total} tools live` : 'backend offline'}
          </span>
        </div>

        <button className="command-trigger" type="button" onClick={() => setPaletteOpen(true)}>
          <span className="command-icon">⌕</span>
          <span>Search tools, packs, tags…</span>
          <kbd>⌘ K</kbd>
        </button>

        <div className="masthead-right">
          <a className="top-link" href="/v2/">Classic</a>
          <a className="top-link" href="/">Legacy</a>
          <span className="operator-chip">
            <i />
            <span><b>OPERATOR</b><small>LOCAL // KEYLESS</small></span>
          </span>
        </div>
      </header>

      <div className="shell">
        <aside className="rail">
          <div className="rail-scroll">
            <div className="rail-section">
              <span className="rail-label">Workspace</span>
              <nav className="nav" aria-label="Primary">
                {NAV.map((item) => (
                  <button key={item.id} className={`nav-item ${view === item.id ? 'active' : ''}`} onClick={() => navigate(item.id)} title={item.label}>
                    <span className="nav-icon">{item.icon}</span>
                    <span>{item.label}</span>
                    {item.id === 'tools' && <em className="nav-count">{tools.length || 158}</em>}
                  </button>
                ))}
              </nav>
            </div>

            <div className="rail-section">
              <div className="rail-label-row">
                <span className="rail-label">Tool Packs</span>
                <span className="rail-mini">{packCounts.length || 16}</span>
              </div>
              <div className="pack-nav">
                <button className={`pack-nav-item ${view === 'tools' && packFilter === 'all' ? 'active' : ''}`} onClick={() => openPack('all')} title="All tools">
                  <span className="pack-dot tone-jade" />
                  <span>All tools</span>
                  <em>{tools.length || 158}</em>
                </button>
                {packCounts.map(([pack, count]) => {
                  const meta = packMeta(pack);
                  return (
                    <button key={pack} className={`pack-nav-item ${view === 'tools' && packFilter === pack ? 'active' : ''}`} onClick={() => openPack(pack)} title={`${meta.label} (${count})`}>
                      <span className={`pack-dot tone-${meta.tone}`} />
                      <span>{meta.label}</span>
                      <em>{count}</em>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          <div className="rail-footer">
            <div className={`pill ${health ? 'ok' : 'bad'}`}>
              {health ? `${health.runtime.total_runs} runs · ${health.runtime.total_errors} errors` : 'backend offline'}
            </div>
            <label className="key-label" htmlFor="api-key">API key (optional)</label>
            <input
              id="api-key"
              className="input input-sm"
              type="password"
              value={apiKey}
              onChange={(event) => setApiKeyState(event.target.value)}
              onBlur={() => saveKey(apiKey)}
              onKeyDown={(event) => {
                if (event.key === 'Enter') saveKey(apiKey);
              }}
              placeholder="X-API-Key"
              autoComplete="off"
            />
            <div className="rail-note">Keyless by default · SQLite local-first · no telemetry</div>
          </div>
        </aside>

        <main className="main">
          <header className="topbar">
            <div className="topbar-copy">
              <div className="eyebrow">
                <span className="eyebrow-dot" />
                {view === 'tools' ? activePackLabel : 'Unified intelligence workspace'}
              </div>
              <h1>{title}</h1>
              <p>{subtitle}</p>
            </div>
            <div className="top-actions">
              <button className="btn btn-ghost" onClick={loadAll}>Refresh</button>
              <button className="btn btn-accent" onClick={() => setPaletteOpen(true)}>⌘K Quick open</button>
            </div>
          </header>

          {view === 'overview' && (
            <OverviewPage
              health={health}
              cases={cases}
              tools={tools}
              packCounts={packCounts}
              onNavigate={navigate}
              onOpenCase={openCase}
              onOpenTool={openTool}
              onOpenPack={openPack}
            />
          )}
          {view === 'tools' && (
            <ToolsPage
              tools={tools}
              initialToolId={selectedToolId}
              packFilter={packFilter}
              onPackChange={setPackFilter}
            />
          )}
          {view === 'cases' && <CasesPage cases={cases} initialCaseId={selectedCaseId} onRefresh={loadAll} notify={notify} />}
          {view === 'watchlists' && <WatchlistsPage tools={tools} watchlists={watchlists} initialWatchId={selectedWatchId} onRefresh={loadAll} notify={notify} />}
          {view === 'sources' && <SourcesPage sources={sources} health={health} />}
        </main>
      </div>

      <CommandPalette
        open={paletteOpen}
        tools={tools}
        onClose={() => setPaletteOpen(false)}
        onSelect={openTool}
      />

      {toast && <div className={`toast show ${toast.tone}`}>{toast.message}</div>}
    </div>
  );
}
