import { useEffect, useMemo, useState } from 'react';
import type { ToolSpec } from '../types';
import { Badge } from '../components/Badge';
import { ToolForm } from '../components/ToolForm';
import { packMeta, packRank } from '../lib/packs';

type Mode = 'all' | 'passive' | 'active' | 'local';

export function ToolsPage({
  tools,
  initialToolId,
  packFilter,
  onPackChange,
}: {
  tools: ToolSpec[];
  initialToolId?: string | null;
  packFilter: string;
  onPackChange: (pack: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [mode, setMode] = useState<Mode>('all');
  const [sort, setSort] = useState<'pack' | 'name'>('pack');
  const [selected, setSelected] = useState<ToolSpec | null>(() => tools.find((tool) => tool.id === initialToolId) || null);

  const packs = useMemo(
    () =>
      Array.from(new Set(tools.map((tool) => tool.pack)))
        .map((pack) => ({ pack, count: tools.filter((tool) => tool.pack === pack).length }))
        .sort((a, b) => packRank(a.pack) - packRank(b.pack)),
    [tools],
  );

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const items = tools.filter((tool) => {
      const packOk = packFilter === 'all' || tool.pack === packFilter;
      const modeOk = mode === 'all' || tool.mode === mode;
      const text = `${tool.id} ${tool.name} ${tool.description} ${(tool.tags || []).join(' ')}`.toLowerCase();
      return packOk && modeOk && (!needle || text.includes(needle));
    });
    return items.sort((a, b) => {
      if (sort === 'name') return a.name.localeCompare(b.name);
      const rank = packRank(a.pack) - packRank(b.pack);
      return rank || a.name.localeCompare(b.name);
    });
  }, [tools, packFilter, mode, query, sort]);

  useEffect(() => {
    if (!initialToolId) return;
    const wanted = tools.find((tool) => tool.id === initialToolId);
    if (wanted) setSelected(wanted);
  }, [initialToolId, tools]);

  useEffect(() => {
    if (selected && packFilter !== 'all' && selected.pack !== packFilter) setSelected(null);
  }, [packFilter, selected]);

  const activePack = packFilter === 'all' ? null : packMeta(packFilter);
  const counts = {
    keyless: tools.filter((tool) => tool.auth === 'none').length,
    active: tools.filter((tool) => tool.mode === 'active').length,
    local: tools.filter((tool) => tool.mode === 'local').length,
  };

  return (
    <div className="catalog">
      <section className="catalog-hero">
        <div>
          <div className="hero-kicker"><span /> Complete engine catalog</div>
          <h2>{activePack ? activePack.label : 'Every tool, one surface.'}</h2>
          <p>
            {activePack
              ? activePack.blurb
              : 'Search by name, id, tag or description. Filter by pack and mode, then open the generated runner without leaving the dashboard.'}
          </p>
          <div className="catalog-stats">
            <span><b>{tools.length}</b> tools</span>
            <span><b>{counts.keyless}</b> keyless</span>
            <span><b>{packs.length}</b> packs</span>
            <span><b>{counts.active}</b> active</span>
            <span><b>{counts.local}</b> local</span>
          </div>
        </div>
        <div className="catalog-search">
          <span className="catalog-search-icon">⌕</span>
          <input
            className="input"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search tools, ids, tags…"
            aria-label="Search tools"
          />
          <kbd>⌘K</kbd>
        </div>
      </section>

      <section className="catalog-toolbar">
        <div className="pack-bar">
          <button className={`pack-tab ${packFilter === 'all' ? 'active' : ''}`} onClick={() => onPackChange('all')}>
            ALL <em>{tools.length}</em>
          </button>
          {packs.map(({ pack, count }) => {
            const meta = packMeta(pack);
            return (
              <button key={pack} className={`pack-tab ${packFilter === pack ? 'active' : ''}`} onClick={() => onPackChange(pack)}>
                <span className={`pack-dot tone-${meta.tone}`} />
                {meta.label} <em>{count}</em>
              </button>
            );
          })}
        </div>
        <div className="catalog-filters">
          <div className="segmented">
            {(['all', 'passive', 'active', 'local'] as Mode[]).map((item) => (
              <button key={item} className={mode === item ? 'active' : ''} onClick={() => setMode(item)}>
                {item === 'all' ? 'All modes' : item}
              </button>
            ))}
          </div>
          <select value={sort} onChange={(event) => setSort(event.target.value as 'pack' | 'name')} aria-label="Sort tools">
            <option value="pack">Sort: pack</option>
            <option value="name">Sort: name</option>
          </select>
        </div>
      </section>

      <div className="catalog-layout">
        <section className="catalog-results">
          <div className="result-line">
            <span><b>{filtered.length}</b> tool{filtered.length === 1 ? '' : 's'} shown</span>
            <span className="dim">{query ? `matching “${query}”` : activePack ? activePack.label : 'all packs'}</span>
          </div>

          <div className="tool-grid catalog-grid">
            {filtered.map((tool, index) => {
              const meta = packMeta(tool.pack);
              return (
                <button key={tool.id} className={`tool-card ${selected?.id === tool.id ? 'active' : ''}`} onClick={() => setSelected(tool)} type="button">
                  <span className="tool-index">{String(index + 1).padStart(2, '0')}</span>
                  <div className="tool-card-top">
                    <span className={`pack-glyph tone-${meta.tone}`}>{meta.icon}</span>
                    <span className="tool-card-title">
                      <strong>{tool.name}</strong>
                      <span className="tool-id">{tool.id}</span>
                    </span>
                    <span className={`mode-pill mode-${tool.mode}`}>{tool.mode}</span>
                  </div>
                  <p>{tool.description}</p>
                  <div className="tool-meta">
                    <Badge tone={meta.tone}>{meta.label}</Badge>
                    <Badge tone="champagne">{tool.auth === 'none' ? 'keyless' : tool.auth}</Badge>
                    {tool.requires_authorization && <Badge tone="red">authorized</Badge>}
                  </div>
                  <span className="tool-open">Open runner <em>→</em></span>
                </button>
              );
            })}
            {!filtered.length && (
              <div className="empty catalog-empty">
                <strong>No tools match this filter.</strong>
                <span>Try a different pack, mode or search term.</span>
                <button className="btn btn-sm" onClick={() => { setQuery(''); setMode('all'); onPackChange('all'); }}>Reset filters</button>
              </div>
            )}
          </div>
        </section>

        <aside className="tool-inspector">
          {selected ? (
            <ToolForm key={selected.id} tool={selected} />
          ) : (
            <div className="inspector-placeholder">
              <div className="inspector-orbit">
                <span className="pack-glyph tone-jade">⌘</span>
              </div>
              <h3>Select an engine</h3>
              <p>Pick any card to open its generated runner. Every tool shares the same result envelope, findings, IOCs and JSON export.</p>
              <div className="inspector-hints">
                <span><b>⌘K</b> command palette</span>
                <span><b>158</b> engines</span>
                <span><b>0</b> API keys for baseline</span>
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
