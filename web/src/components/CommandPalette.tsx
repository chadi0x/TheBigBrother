import { useEffect, useMemo, useRef, useState } from 'react';
import type { KeyboardEvent } from 'react';
import type { ToolSpec } from '../types';
import { packMeta } from '../lib/packs';

export function CommandPalette({
  open,
  tools,
  onClose,
  onSelect,
}: {
  open: boolean;
  tools: ToolSpec[];
  onClose: () => void;
  onSelect: (id: string, pack: string) => void;
}) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (!open) return;
    setQuery('');
    setActive(0);
    window.requestAnimationFrame(() => inputRef.current?.focus());
  }, [open]);

  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    const matches = !needle
      ? tools
      : tools.filter((tool) =>
          `${tool.id} ${tool.name} ${tool.pack} ${tool.description} ${(tool.tags || []).join(' ')}`
            .toLowerCase()
            .includes(needle),
        );
    return matches.slice(0, 40);
  }, [query, tools]);

  useEffect(() => {
    setActive((current) => Math.min(current, Math.max(0, filtered.length - 1)));
  }, [filtered.length]);

  if (!open) return null;

  const choose = (tool: ToolSpec) => {
    onSelect(tool.id, tool.pack);
    onClose();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.key === 'ArrowDown') {
      event.preventDefault();
      setActive((current) => Math.min(filtered.length - 1, current + 1));
      return;
    }
    if (event.key === 'ArrowUp') {
      event.preventDefault();
      setActive((current) => Math.max(0, current - 1));
      return;
    }
    if (event.key === 'Enter' && filtered[active]) {
      event.preventDefault();
      choose(filtered[active]);
    }
  };

  return (
    <div className="palette-scrim" onMouseDown={onClose} role="presentation">
      <div className="palette" onMouseDown={(event) => event.stopPropagation()} role="dialog" aria-modal="true" aria-label="Command palette">
        <div className="palette-search">
          <span className="palette-icon">⌕</span>
          <input
            ref={inputRef}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            onKeyDown={onKeyDown}
            placeholder="Search 158 tools, packs, tags…"
            aria-label="Search tools"
          />
          <kbd>ESC</kbd>
        </div>
        <div className="palette-meta">
          <span>{filtered.length} match{filtered.length === 1 ? '' : 'es'}</span>
          <span>↑ ↓ navigate · ↵ open</span>
        </div>
        <div className="palette-list">
          {filtered.map((tool, index) => {
            const meta = packMeta(tool.pack);
            return (
              <button
                key={tool.id}
                type="button"
                className={`palette-row ${index === active ? 'active' : ''}`}
                onMouseEnter={() => setActive(index)}
                onClick={() => choose(tool)}
              >
                <span className={`pack-glyph tone-${meta.tone}`}>{meta.icon}</span>
                <span className="palette-main">
                  <strong>{tool.name}</strong>
                  <small>{tool.id} · {tool.description}</small>
                </span>
                <span className="palette-pack">{meta.label}</span>
                <span className={`mode-dot mode-${tool.mode}`}>{tool.mode}</span>
              </button>
            );
          })}
          {!filtered.length && <div className="palette-empty">No tool matches “{query}”.</div>}
        </div>
        <div className="palette-footer">
          <span><b>⌘K</b> quick switch</span>
          <span>158 tools · 157 keyless · local-first</span>
        </div>
      </div>
    </div>
  );
}
