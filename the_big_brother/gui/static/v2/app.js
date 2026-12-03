/* The Big Brother VX.2 console — dependency-free, API-driven. */
(() => {
  'use strict';

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  const state = {
    view: 'overview',
    tools: [],
    packs: [],
    health: null,
    cases: [],
    watchlists: [],
    sources: [],
    filters: { pack: 'all', q: '' },
    selectedTool: null,
    selectedCase: null,
    selectedWatch: null,
    pendingTool: null,
    lastResult: null,
  };

  const VIEW_META = {
    overview: ['Overview', 'Keyless OSINT platform · CLI · MCP · cases · watchlists · reports'],
    tools: ['Tools', 'Run any VX.2 engine with a generated form'],
    cases: ['Cases', 'Persistent investigations, evidence graph and reports'],
    watchlists: ['Watchlists', 'Scheduled checks, snapshots, diffs and alerts'],
    sources: ['Sources', 'Upstream providers, auth model and runtime health'],
  };

  /* ------------------------------------------------------------------ utils */
  function esc(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }
  function fmtMs(value) {
    const n = Number(value) || 0;
    return n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${n}ms`;
  }
  function fmtDate(value) {
    if (!value) return '—';
    try { return new Date(value).toLocaleString(); } catch { return String(value); }
  }
  function riskColor(score) {
    const n = Number(score) || 0;
    if (n >= 70) return 'var(--red)';
    if (n >= 35) return 'var(--amber)';
    return 'var(--jade)';
  }
  function riskRing(risk) {
    const score = Number(risk && risk.score) || 0;
    return `<div class="risk-ring" style="--pct:${score};--ring:${riskColor(score)}">
      <div><span>${score}</span><small>${esc(risk && risk.grade || '?')}</small></div>
    </div>`;
  }
  function badge(label, color = '') {
    return `<span class="chip ${esc(color)}">${esc(label)}</span>`;
  }
  function toast(message, kind = '') {
    const el = $('#toast');
    el.textContent = message;
    el.className = `toast show ${kind}`;
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => { el.className = 'toast'; }, 4200);
  }
  function loadingRow(text = 'Working…') {
    return `<div class="loading-row"><span class="spinner"></span>${esc(text)}</div>`;
  }
  function readFileBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || '');
        resolve(result.includes(',') ? result.split(',', 2)[1] : result);
      };
      reader.onerror = reject;
      reader.readAsDataURL(file);
    });
  }
  function errorCard(error) {
    return `<div class="card"><div class="card-head"><h3>Request failed</h3></div>
      <p class="muted">${esc(error && error.message || error)}</p>
      <p class="small dim">Check that the backend is running and that the API key is correct.</p></div>`;
  }

  /* -------------------------------------------------------------------- api */
  function authHeaders() {
    const headers = { Accept: 'application/json' };
    const key = localStorage.getItem('bb_api_key');
    if (key) headers['X-API-Key'] = key;
    return headers;
  }
  async function api(path, options = {}) {
    const headers = { ...authHeaders(), ...(options.headers || {}) };
    if (options.body && !(options.body instanceof FormData)) headers['Content-Type'] = 'application/json';
    const response = await fetch(path, { ...options, headers });
    if (!response.ok) {
      let detail = `HTTP ${response.status}`;
      try {
        const payload = await response.json();
        detail = payload.detail || payload.error || payload.summary || detail;
      } catch { /* ignore */ }
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
    }
    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('application/json')) return response.json();
    return response.text();
  }
  async function downloadReport(caseId, format) {
    const response = await fetch(`/api/v2/cases/${encodeURIComponent(caseId)}/report?format=${encodeURIComponent(format)}`, {
      headers: authHeaders(),
    });
    if (!response.ok) throw new Error(`Report failed: HTTP ${response.status}`);
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const ext = { md: 'md', html: 'html', json: 'json', csv: 'csv', stix: 'stix.json', misp: 'misp.json', pdf: 'pdf' }[format] || format;
    link.href = url;
    link.download = `case-${caseId}.${ext}`;
    link.click();
    URL.revokeObjectURL(url);
  }

  /* ------------------------------------------------------------------ shell */
  function setView(view) {
    state.view = view;
    $$('.nav-item[data-view]').forEach((item) => item.classList.toggle('active', item.dataset.view === view));
    const [title, subtitle] = VIEW_META[view] || VIEW_META.overview;
    $('#view-title').textContent = title;
    $('#view-subtitle').textContent = subtitle;
    $('#view').innerHTML = loadingRow('Loading…');
    if (view === 'overview') loadOverview();
    if (view === 'tools') loadTools();
    if (view === 'cases') loadCases();
    if (view === 'watchlists') loadWatchlists();
    if (view === 'sources') loadSources();
  }

  async function refreshHealth() {
    try {
      const health = await api('/api/v2/health');
      state.health = health;
      const pill = $('#health-pill');
      pill.textContent = `${health.runtime ? health.runtime.total_runs : 0} runs · ${health.tools ? health.tools.total : 0} tools`;
      pill.className = 'pill ok';
    } catch (error) {
      const pill = $('#health-pill');
      pill.textContent = 'backend offline';
      pill.className = 'pill bad';
    }
  }

  /* --------------------------------------------------------------- overview */
  async function loadOverview() {
    try {
      await ensureTools();
      const [health, cases] = await Promise.all([
        api('/api/v2/health'),
        api('/api/v2/cases?limit=6'),
      ]);
      state.health = health;
      state.cases = cases.cases || [];
      const tools = health.tools || {};
      const runtime = health.runtime || {};
      $('#view').innerHTML = `
        <div class="hero">
          <div>
            <h2>From a target to evidence in one pass.</h2>
            <p>Run the flagship passive workflow: DNS matrix, email authentication, subdomains, security.txt and HTTP posture — merged into one scored envelope.</p>
            <form id="quick-form" class="hero-form">
              <input class="input" id="quick-target" placeholder="example.com" autocomplete="off" required>
              <button class="btn btn-accent" type="submit">Run investigation</button>
            </form>
            <div id="quick-result" style="margin-top:16px"></div>
          </div>
          <div class="hero-side">
            ${badge('35+ keyless tools', 'jade')}
            ${badge('MCP-native', 'ice')}
            ${badge('SQLite cases + graph', 'champagne')}
            ${badge('Watchlists + diffs', 'violet')}
            ${badge('STIX 2.1 reports', 'amber')}
          </div>
        </div>
        <div class="grid grid-4">
          <div class="stat stat-accent"><b>${tools.total ?? '—'}</b><span>Registered tools</span></div>
          <div class="stat"><b>${tools.keyless ?? '—'}</b><span>Keyless</span></div>
          <div class="stat"><b>${tools.packs ?? '—'}</b><span>Packs</span></div>
          <div class="stat stat-warn"><b>${runtime.error_rate != null ? Math.round(runtime.error_rate * 100) + '%' : '—'}</b><span>Runtime error rate</span></div>
        </div>
        <div class="split">
          <div class="card">
            <div class="card-head"><div><h2>Recent cases</h2><p>Your investigations, stored locally.</p></div>
              <button class="btn btn-sm" data-go="cases">Open cases</button></div>
            <div id="recent-cases">${renderCaseList(state.cases, null)}</div>
          </div>
          <div class="card">
            <div class="card-head"><div><h2>Quick tools</h2><p>Useful starting points.</p></div>
              <button class="btn btn-sm" data-go="tools">All tools</button></div>
            <div class="item-list">
              ${['domain_investigation', 'subdomain_enum', 'email_auth_audit', 'js_recon', 'github_identity', 'favicon_hash']
                .map((id) => `<div class="item" data-quick-tool="${esc(id)}"><div class="item-main"><strong>${esc(id)}</strong><span>${esc((state.tools.find((t) => t.id === id) || {}).name || 'Run tool')}</span></div><span class="chip jade">run</span></div>`)
                .join('')}
            </div>
          </div>
        </div>`;
      $('#quick-form').addEventListener('submit', (event) => {
        event.preventDefault();
        const target = $('#quick-target').value.trim();
        if (!target) return;
        runTool('domain_investigation', { target }, $('#quick-result'));
      });
      $$('[data-go]').forEach((button) => button.addEventListener('click', () => setView(button.dataset.go)));
      $$('[data-quick-tool]').forEach((item) => item.addEventListener('click', () => {
        state.pendingTool = item.dataset.quickTool;
        setView('tools');
      }));
      $$('#recent-cases [data-case]').forEach((item) => item.addEventListener('click', () => {
        state.selectedCase = item.dataset.case;
        setView('cases');
      }));
    } catch (error) {
      $('#view').innerHTML = errorCard(error);
    }
  }

  /* ------------------------------------------------------------------ tools */
  async function ensureTools() {
    if (state.tools.length) return;
    const payload = await api('/api/v2/tools');
    state.tools = payload.tools || [];
    state.packs = Array.from(new Set(state.tools.map((tool) => tool.pack))).sort();
  }

  async function loadTools() {
    try {
      await ensureTools();
      const filtered = state.tools.filter((tool) => {
        const packOk = state.filters.pack === 'all' || tool.pack === state.filters.pack;
        const query = state.filters.q.toLowerCase();
        const textOk = !query || `${tool.id} ${tool.name} ${tool.description} ${tool.tags.join(' ')}`.toLowerCase().includes(query);
        return packOk && textOk;
      });
      $('#view').innerHTML = `
        <div class="card">
          <div class="card-head">
            <div><h2>Tool catalog</h2><p>${filtered.length} of ${state.tools.length} tools · generated forms · no API keys required</p></div>
            <input class="input input-sm" id="tool-search" style="max-width:280px" placeholder="Search tools…" value="${esc(state.filters.q)}">
          </div>
          <div class="pack-bar" id="pack-bar">
            <span class="chip ${state.filters.pack === 'all' ? 'active' : ''}" data-pack="all">ALL</span>
            ${state.packs.map((pack) => `<span class="chip ${state.filters.pack === pack ? 'active' : ''}" data-pack="${esc(pack)}">${esc(pack.toUpperCase())}</span>`).join('')}
          </div>
        </div>
        <div class="split">
          <div class="tool-grid" id="tool-grid">
            ${filtered.map(renderToolCard).join('') || '<div class="empty">No tools match this filter.</div>'}
          </div>
          <div id="tool-runner">${state.selectedTool ? renderToolRunner(state.selectedTool) : '<div class="empty">Select a tool to open its runner.</div>'}</div>
        </div>`;

      $('#tool-search').addEventListener('input', (event) => {
        state.filters.q = event.target.value;
        const filteredNow = filterTools();
        $('#tool-grid').innerHTML = filteredNow.map(renderToolCard).join('') || '<div class="empty">No tools match this filter.</div>';
        bindToolCards();
      });
      $$('#pack-bar [data-pack]').forEach((chip) => chip.addEventListener('click', () => {
        state.filters.pack = chip.dataset.pack;
        setView('tools');
      }));
      bindToolCards();
      if (state.pendingTool) {
        const pending = state.pendingTool;
        state.pendingTool = null;
        selectTool(pending);
      } else if (state.selectedTool) {
        bindToolRunner(state.selectedTool);
      }
    } catch (error) {
      $('#view').innerHTML = errorCard(error);
    }
  }

  function filterTools() {
    return state.tools.filter((tool) => {
      const packOk = state.filters.pack === 'all' || tool.pack === state.filters.pack;
      const query = state.filters.q.toLowerCase();
      const textOk = !query || `${tool.id} ${tool.name} ${tool.description} ${tool.tags.join(' ')}`.toLowerCase().includes(query);
      return packOk && textOk;
    });
  }

  function renderToolCard(tool) {
    return `<div class="tool-card ${state.selectedTool && state.selectedTool.id === tool.id ? 'active' : ''}" data-tool="${esc(tool.id)}">
      <div class="row"><strong>${esc(tool.name)}</strong><span class="spacer"></span>${badge(tool.mode, tool.mode === 'active' ? 'amber' : tool.mode === 'local' ? 'violet' : 'jade')}</div>
      <span class="tool-id">${esc(tool.id)}</span>
      <p>${esc(tool.description)}</p>
      <div class="tool-meta">${badge(tool.pack, 'ice')}${badge(tool.auth === 'none' ? 'keyless' : tool.auth, 'champagne')}${tool.requires_authorization ? badge('authorization', 'red') : ''}</div>
    </div>`;
  }

  function bindToolCards() {
    $$('[data-tool]').forEach((card) => card.addEventListener('click', () => selectTool(card.dataset.tool)));
  }

  function selectTool(toolId) {
    const tool = state.tools.find((item) => item.id === toolId);
    if (!tool) return;
    state.selectedTool = tool;
    $$('.tool-card').forEach((card) => card.classList.toggle('active', card.dataset.tool === toolId));
    const runner = $('#tool-runner');
    if (runner) {
      runner.innerHTML = renderToolRunner(tool);
      bindToolRunner(tool);
      runner.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  }

  function renderToolRunner(tool) {
    return `<div class="card" id="runner-card">
      <div class="card-head">
        <div><h2>${esc(tool.name)}</h2><p>${esc(tool.description)}</p></div>
        ${badge(tool.id, 'ice')}
      </div>
      <div class="row" style="margin-bottom:12px">
        ${badge(tool.pack, 'champagne')}${badge(tool.mode, tool.mode === 'active' ? 'amber' : 'jade')}${badge(tool.auth === 'none' ? 'keyless' : tool.auth, 'violet')}${badge(`cache ${tool.cache_ttl}s`, '')}
      </div>
      ${tool.requires_authorization ? `<div class="auth-warning">This tool actively probes a target or handles person data. Confirm you have explicit permission before running it.</div>` : ''}
      <form id="tool-form">
        ${tool.inputs.map((field) => renderField(field)).join('')}
        ${tool.requires_authorization ? `<label class="field-toggle"><input type="checkbox" name="authorized"> <span class="small">I have permission to test this target</span></label>` : ''}
        <div class="row" style="margin-top:8px">
          <button class="btn btn-accent" type="submit">Run ${esc(tool.name)}</button>
          <span class="small dim">${tool.sources && tool.sources.length ? 'Sources: ' + esc(tool.sources.join(' · ')) : ''}</span>
        </div>
      </form>
      <div id="tool-result" style="margin-top:16px"></div>
    </div>`;
  }

  function renderField(field) {
    const id = `field-${field.name}`;
    const required = field.required ? 'required' : '';
    const hint = field.hint ? `<span class="hint">${esc(field.hint)}</span>` : '';
    if (field.type === 'toggle') {
      return `<label class="field-toggle"><input type="checkbox" id="${esc(id)}" name="${esc(field.name)}" ${field.default ? 'checked' : ''}> <span>${esc(field.label)}</span></label>${hint}`;
    }
    if (field.type === 'textarea') {
      return `<div class="field"><label for="${esc(id)}">${esc(field.label)}</label><textarea id="${esc(id)}" name="${esc(field.name)}" placeholder="${esc(field.placeholder)}" ${required}>${esc(field.default ?? '')}</textarea>${hint}</div>`;
    }
    if (field.type === 'file') {
      return `<div class="field"><label for="${esc(id)}">${esc(field.label)}</label><input class="input" id="${esc(id)}" name="${esc(field.name)}" type="file" ${required}>${hint}</div>`;
    }
    if (field.type === 'select') {
      return `<div class="field"><label for="${esc(id)}">${esc(field.label)}</label><select id="${esc(id)}" name="${esc(field.name)}" ${required}>${(field.options || []).map((option) => `<option value="${esc(option)}" ${String(field.default ?? '') === String(option) ? 'selected' : ''}>${esc(option)}</option>`).join('')}</select>${hint}</div>`;
    }
    const type = field.type === 'password' ? 'password' : field.type === 'number' ? 'number' : 'text';
    return `<div class="field"><label for="${esc(id)}">${esc(field.label)}</label><input class="input" id="${esc(id)}" name="${esc(field.name)}" type="${type}" placeholder="${esc(field.placeholder)}" value="${esc(field.default ?? '')}" ${required} autocomplete="off">${hint}</div>`;
  }

  function bindToolRunner(tool) {
    const form = $('#tool-form');
    if (!form) return;
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const payload = {};
      for (const field of tool.inputs) {
        const input = form.elements[field.name];
        if (!input) continue;
        if (field.type === 'file') {
          const file = input.files && input.files[0];
          if (!file) {
            if (field.required) {
              toast('Choose a file first.', 'bad');
              return;
            }
            continue;
          }
          payload[field.name] = await readFileBase64(file);
          const filenameInput = form.elements.filename;
          if (filenameInput && !filenameInput.value.trim()) filenameInput.value = file.name;
          continue;
        }
        if (field.type === 'toggle') {
          payload[field.name] = input.checked;
          continue;
        }
        const value = input.value.trim();
        if (value === '' && !field.required) continue;
        payload[field.name] = field.type === 'number' ? Number(value) : value;
      }
      if (tool.requires_authorization) payload.authorized = Boolean(form.elements.authorized && form.elements.authorized.checked);
      runTool(tool.id, payload, $('#tool-result'));
    });
  }

  /* ----------------------------------------------------------------- result */
  async function runTool(toolId, payload, container) {
    if (!container) return;
    container.innerHTML = loadingRow(`Running ${toolId}…`);
    try {
      const result = await api(`/api/v2/tools/${encodeURIComponent(toolId)}/run`, {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      state.lastResult = result;
      renderResult(result, container);
      refreshHealth();
    } catch (error) {
      container.innerHTML = errorCard(error);
    }
  }

  function renderResult(result, container) {
    const risk = result.risk || {};
    const findings = result.findings || [];
    const sources = result.sources || [];
    const statusColor = result.status === 'error' ? 'red' : result.status === 'degraded' ? 'amber' : 'jade';
    container.innerHTML = `<div class="result">
      <div class="result-head">
        ${riskRing(risk)}
        <div class="result-title">
          <h3>${esc(result.tool)} <span class="dim mono">→</span> ${esc(result.target)}</h3>
          <p>${badge(result.status, statusColor)} ${badge(risk.tier || 'UNKNOWN', risk.tier === 'CRITICAL' || risk.tier === 'HIGH' ? 'red' : 'champagne')} ${badge(`${result.elapsed_ms || 0}ms`, '')}</p>
        </div>
        <div class="row">
          <button class="btn btn-sm" id="copy-result">Copy JSON</button>
          <button class="btn btn-sm" id="download-result">Download</button>
        </div>
      </div>
      <div class="summary">${esc(result.summary || 'No summary returned.')}</div>
      ${result.error ? `<div class="auth-warning">${esc(result.error)}</div>` : ''}
      ${findings.length ? `<div><h3 style="margin:0 0 8px;font-size:13px">Findings</h3><div class="findings">${findings.map(renderFinding).join('')}</div></div>` : '<p class="muted small">No findings returned.</p>'}
      ${sources.length ? `<div><h3 style="margin:0 0 6px;font-size:13px">Sources</h3><div class="row">${sources.map((source) => badge(`${source.name || source} · ${source.status || 'ok'}`, 'ice')).join('')}</div></div>` : ''}
      <details><summary>Structured data</summary><pre class="code">${esc(JSON.stringify(result.data || {}, null, 2))}</pre></details>
      <details><summary>Raw envelope</summary><pre class="code">${esc(JSON.stringify(result, null, 2))}</pre></details>
    </div>`;
    $('#copy-result').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(JSON.stringify(result, null, 2)); toast('Envelope copied.', 'ok'); }
      catch { toast('Clipboard unavailable.', 'bad'); }
    });
    $('#download-result').addEventListener('click', () => {
      const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `${result.tool}-${Date.now()}.json`;
      link.click();
      URL.revokeObjectURL(url);
    });
  }

  function renderFinding(finding) {
    return `<div class="finding">
      <div class="finding-head"><span class="sev ${esc(finding.severity)}">${esc(String(finding.severity || 'info').toUpperCase())}</span><strong>${esc(finding.title)}</strong></div>
      ${finding.detail ? `<p>${esc(finding.detail)}</p>` : ''}
      ${finding.recommendation ? `<p class="fix">FIX // ${esc(finding.recommendation)}</p>` : ''}
    </div>`;
  }

  /* ------------------------------------------------------------------ cases */
  async function loadCases() {
    try {
      const payload = await api('/api/v2/cases?limit=100');
      state.cases = payload.cases || [];
      $('#view').innerHTML = `<div class="split">
        <div class="card">
          <div class="card-head"><div><h2>Cases</h2><p>${state.cases.length} stored investigation(s).</p></div></div>
          <form id="case-form" class="card" style="background:var(--panel-2);margin-bottom:14px">
            <div class="field"><label>Case name</label><input class="input" name="name" placeholder="ACME Q4" required></div>
            <div class="grid grid-2">
              <div class="field"><label>Target</label><input class="input" name="target" placeholder="acme.com"></div>
              <div class="field"><label>Description</label><input class="input" name="description" placeholder="optional"></div>
            </div>
            <button class="btn btn-accent btn-sm" type="submit">Create case</button>
          </form>
          <div class="item-list" id="case-list">${renderCaseList(state.cases, state.selectedCase)}</div>
        </div>
        <div id="case-detail">${state.selectedCase ? loadingRow('Loading case…') : '<div class="empty">Select a case to open its evidence.</div>'}</div>
      </div>`;
      $('#case-form').addEventListener('submit', async (event) => {
        event.preventDefault();
        const form = event.target;
        try {
          const created = await api('/api/v2/cases', {
            method: 'POST',
            body: JSON.stringify({
              name: form.elements.name.value.trim(),
              target: form.elements.target.value.trim(),
              description: form.elements.description.value.trim(),
            }),
          });
          toast(`Case created: ${created.id}`, 'ok');
          state.selectedCase = created.id;
          loadCases();
        } catch (error) { toast(error.message, 'bad'); }
      });
      $$('#case-list [data-case]').forEach((item) => item.addEventListener('click', () => openCase(item.dataset.case)));
      if (state.selectedCase) openCase(state.selectedCase);
    } catch (error) {
      $('#view').innerHTML = errorCard(error);
    }
  }

  function renderCaseList(cases, selected) {
    if (!cases.length) return '<div class="empty">No cases yet. Create one above.</div>';
    return cases.map((item) => `<div class="item ${selected === item.id ? 'active' : ''}" data-case="${esc(item.id)}">
      <div class="item-main"><strong>${esc(item.name)}</strong><span>${esc(item.target || 'no target')} · ${item.run_count || 0} run(s) · ${item.entity_count || 0} entit(y/ies)</span></div>
      <span class="chip ${item.finding_count ? 'amber' : 'jade'}">${item.finding_count || 0} findings</span>
    </div>`).join('');
  }

  async function openCase(caseId) {
    state.selectedCase = caseId;
    $$('#case-list [data-case]').forEach((item) => item.classList.toggle('active', item.dataset.case === caseId));
    const container = $('#case-detail');
    if (!container) return;
    container.innerHTML = loadingRow('Loading case…');
    try {
      const [detail, runs, graph, notes] = await Promise.all([
        api(`/api/v2/cases/${encodeURIComponent(caseId)}`),
        api(`/api/v2/cases/${encodeURIComponent(caseId)}/runs`),
        api(`/api/v2/cases/${encodeURIComponent(caseId)}/graph`),
        api(`/api/v2/cases/${encodeURIComponent(caseId)}/notes`),
      ]);
      container.innerHTML = `<div class="card">
        <div class="card-head">
          <div><h2>${esc(detail.name)}</h2><p>${esc(detail.target || 'no target')} · created ${esc(fmtDate(detail.created_at))}</p></div>
          <div class="row">${['md', 'html', 'json', 'csv', 'stix', 'misp', 'pdf'].map((format) => `<button class="btn btn-sm" data-report="${format}">${format.toUpperCase()}</button>`).join('')}</div>
        </div>
        <div class="grid grid-3" style="margin-bottom:14px">
          <div class="stat"><b>${detail.run_count || 0}</b><span>Runs</span></div>
          <div class="stat"><b>${detail.entity_count || 0}</b><span>Entities</span></div>
          <div class="stat"><b>${detail.finding_count || 0}</b><span>Findings</span></div>
        </div>
        <h3 style="font-size:13px;margin:0 0 8px">Evidence graph</h3>
        ${renderGraph(graph)}
        <div class="hr"></div>
        <h3 style="font-size:13px;margin:0 0 8px">Runs</h3>
        <table class="table"><thead><tr><th>Run</th><th>Tool</th><th>Status</th><th>Risk</th><th>Target</th></tr></thead><tbody>
          ${(runs.runs || []).map((run) => `<tr><td><code>${esc(run.id)}</code></td><td>${esc(run.tool)}</td><td>${esc(run.status)}</td><td>${esc(run.risk_score)}</td><td>${esc(run.target)}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No runs yet. Run a tool with this case id.</td></tr>'}
        </tbody></table>
        <div class="hr"></div>
        <h3 style="font-size:13px;margin:0 0 8px">Notes</h3>
        <div class="item-list">${(notes.notes || []).map((note) => `<div class="item"><div class="item-main"><strong>${esc(note.body)}</strong><span>${esc(fmtDate(note.created_at))}</span></div></div>`).join('') || '<div class="muted small">No notes.</div>'}</div>
        <form id="note-form" class="row" style="margin-top:10px">
          <input class="input" name="body" placeholder="Add an analyst note…" style="flex:1">
          <button class="btn btn-sm" type="submit">Add note</button>
        </form>
      </div>`;
      $$('[data-report]').forEach((button) => button.addEventListener('click', async () => {
        try { await downloadReport(caseId, button.dataset.report); toast(`Downloaded ${button.dataset.report.toUpperCase()}.`, 'ok'); }
        catch (error) { toast(error.message, 'bad'); }
      }));
      $('#note-form').addEventListener('submit', async (event) => {
        event.preventDefault();
        const body = event.target.elements.body.value.trim();
        if (!body) return;
        try {
          await api(`/api/v2/cases/${encodeURIComponent(caseId)}/notes`, { method: 'POST', body: JSON.stringify({ body }) });
          openCase(caseId);
        } catch (error) { toast(error.message, 'bad'); }
      });
    } catch (error) {
      container.innerHTML = errorCard(error);
    }
  }

  function renderGraph(graph) {
    const nodes = (graph.nodes || []).slice(0, 28);
    if (!nodes.length) return '<div class="empty">No entities yet. Run a tool with this case id.</div>';
    const width = 760;
    const height = 320;
    const centerX = width / 2;
    const centerY = height / 2;
    const center = nodes.find((node) => node.type === 'target') || nodes[0];
    const others = nodes.filter((node) => node.id !== center.id);
    const radius = Math.min(135, 90 + others.length * 3);
    const positions = { [center.id]: [centerX, centerY] };
    others.forEach((node, index) => {
      const angle = (Math.PI * 2 * index) / Math.max(1, others.length) - Math.PI / 2;
      positions[node.id] = [centerX + Math.cos(angle) * radius, centerY + Math.sin(angle) * radius];
    });
    const colors = { target: 'var(--jade)', domain: 'var(--champagne)', ip: 'var(--ice)', email: 'var(--violet)', url: 'var(--champagne)', hash_sha256: 'var(--amber)', cve: 'var(--red)' };
    const edges = (graph.edges || []).filter((edge) => positions[edge.source] && positions[edge.target]);
    return `<svg class="graph" viewBox="0 0 ${width} ${height}" role="img" aria-label="Evidence graph">
      ${edges.map((edge) => {
        const [x1, y1] = positions[edge.source];
        const [x2, y2] = positions[edge.target];
        return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="#203040" stroke-width="1"/>`;
      }).join('')}
      ${nodes.map((node) => {
        const [x, y] = positions[node.id];
        const color = colors[node.type] || 'var(--muted)';
        const label = String(node.label || node.value).slice(0, 26);
        return `<g><circle cx="${x}" cy="${y}" r="${node.id === center.id ? 9 : 6}" fill="${color}" opacity="0.9"/>
          <text x="${x + 9}" y="${y + 3}">${esc(label)}</text></g>`;
      }).join('')}
    </svg>`;
  }

  /* -------------------------------------------------------------- watchlists */
  async function loadWatchlists() {
    try {
      await ensureTools();
      const payload = await api('/api/v2/watchlists');
      state.watchlists = payload.watchlists || [];
      $('#view').innerHTML = `<div class="split">
        <div class="card">
          <div class="card-head"><div><h2>Watchlists</h2><p>${state.watchlists.length} monitor(s) · snapshots + diffs.</p></div></div>
          <form id="watch-form" class="card" style="background:var(--panel-2);margin-bottom:14px">
            <div class="field"><label>Name</label><input class="input" name="name" placeholder="ACME DNS watch" required></div>
            <div class="grid grid-2">
              <div class="field"><label>Tool</label><select name="tool">${state.tools.filter((tool) => !tool.requires_authorization).slice().sort((a, b) => a.id.localeCompare(b.id)).map((tool) => `<option value="${esc(tool.id)}">${esc(tool.name)}</option>`).join('')}</select></div>
              <div class="field"><label>Target</label><input class="input" name="target" placeholder="acme.com" required></div>
            </div>
            <div class="grid grid-2">
              <div class="field"><label>Interval</label><select name="interval"><option value="3600">1 hour</option><option value="21600" selected>6 hours</option><option value="86400">24 hours</option><option value="604800">7 days</option></select></div>
              <div class="field"><label>Webhook (optional)</label><input class="input" name="channels" placeholder="https://hooks.slack.com/..."></div>
            </div>
            <button class="btn btn-accent btn-sm" type="submit">Create watchlist</button>
          </form>
          <div class="item-list" id="watch-list">${renderWatchList(state.watchlists, state.selectedWatch)}</div>
        </div>
        <div id="watch-detail">${state.selectedWatch ? loadingRow('Loading watchlist…') : '<div class="empty">Select a watchlist to inspect diffs.</div>'}</div>
      </div>`;
      $('#watch-form').addEventListener('submit', async (event) => {
        event.preventDefault();
        const form = event.target;
        const channels = form.elements.channels.value.trim();
        try {
          const created = await api('/api/v2/watchlists', {
            method: 'POST',
            body: JSON.stringify({
              name: form.elements.name.value.trim(),
              tool: form.elements.tool.value,
              target: form.elements.target.value.trim(),
              interval_seconds: Number(form.elements.interval.value),
              channels: channels ? [channels] : [],
            }),
          });
          toast(`Watchlist created: ${created.id}`, 'ok');
          state.selectedWatch = created.id;
          loadWatchlists();
        } catch (error) { toast(error.message, 'bad'); }
      });
      $$('#watch-list [data-watch]').forEach((item) => item.addEventListener('click', () => openWatch(item.dataset.watch)));
      if (state.selectedWatch) openWatch(state.selectedWatch);
    } catch (error) {
      $('#view').innerHTML = errorCard(error);
    }
  }

  function renderWatchList(watchlists, selected) {
    if (!watchlists.length) return '<div class="empty">No watchlists yet. Create one above.</div>';
    return watchlists.map((item) => `<div class="item ${selected === item.id ? 'active' : ''}" data-watch="${esc(item.id)}">
      <div class="item-main"><strong>${esc(item.name)}</strong><span>${esc(item.tool)} · ${esc(item.target)} · every ${esc(item.interval_seconds)}s</span></div>
      <span class="chip ${item.enabled ? 'jade' : 'red'}">${item.enabled ? 'on' : 'off'}</span>
    </div>`).join('');
  }

  async function openWatch(watchId) {
    state.selectedWatch = watchId;
    $$('#watch-list [data-watch]').forEach((item) => item.classList.toggle('active', item.dataset.watch === watchId));
    const container = $('#watch-detail');
    if (!container) return;
    container.innerHTML = loadingRow('Loading watchlist…');
    try {
      const [watchlist, history] = await Promise.all([
        api(`/api/v2/watchlists/${encodeURIComponent(watchId)}`),
        api(`/api/v2/watchlists/${encodeURIComponent(watchId)}/history?limit=20`),
      ]);
      container.innerHTML = `<div class="card">
        <div class="card-head"><div><h2>${esc(watchlist.name)}</h2><p>${esc(watchlist.tool)} → ${esc(watchlist.target)}</p></div>
          <div class="row"><button class="btn btn-accent btn-sm" id="run-watch">Run now</button><button class="btn btn-danger btn-sm" id="delete-watch">Delete</button></div></div>
        <div class="grid grid-3" style="margin-bottom:14px">
          <div class="stat"><b>${watchlist.snapshot_count || 0}</b><span>Snapshots</span></div>
          <div class="stat"><b>${esc(watchlist.last_status || '—')}</b><span>Last status</span></div>
          <div class="stat"><b>${esc(watchlist.last_run_at ? fmtDate(watchlist.last_run_at) : 'never')}</b><span>Last run</span></div>
        </div>
        <h3 style="font-size:13px;margin:0 0 8px">History</h3>
        <table class="table"><thead><tr><th>Snapshot</th><th>Created</th><th>Summary</th><th>Risk Δ</th></tr></thead><tbody>
          ${(history.snapshots || []).map((snapshot) => `<tr><td><code>${esc(snapshot.id)}</code></td><td>${esc(fmtDate(snapshot.created_at))}</td><td>${esc((snapshot.diff || {}).summary || '')}</td><td>${esc((snapshot.diff || {}).risk_before ?? '—')} → ${esc((snapshot.diff || {}).risk_after ?? '—')}</td></tr>`).join('') || '<tr><td colspan="4" class="muted">No snapshots yet. Run it now.</td></tr>'}
        </tbody></table>
      </div>`;
      $('#run-watch').addEventListener('click', async () => {
        try {
          const result = await api(`/api/v2/watchlists/${encodeURIComponent(watchId)}/run`, { method: 'POST' });
          toast(result.diff.summary || 'Watchlist ran.', 'ok');
          openWatch(watchId);
          loadWatchlists();
        } catch (error) { toast(error.message, 'bad'); }
      });
      $('#delete-watch').addEventListener('click', async () => {
        if (!confirm('Delete this watchlist and its snapshots?')) return;
        try {
          await api(`/api/v2/watchlists/${encodeURIComponent(watchId)}`, { method: 'DELETE' });
          state.selectedWatch = null;
          toast('Watchlist deleted.', 'ok');
          loadWatchlists();
        } catch (error) { toast(error.message, 'bad'); }
      });
    } catch (error) {
      container.innerHTML = errorCard(error);
    }
  }

  /* ---------------------------------------------------------------- sources */
  async function loadSources() {
    try {
      const [payload, health] = await Promise.all([
        api('/api/v2/sources'),
        api('/api/v2/sources/health'),
      ]);
      state.sources = payload.sources || [];
      const runtime = health.runtime || {};
      $('#view').innerHTML = `<div class="card">
        <div class="card-head"><div><h2>Sources</h2><p>${state.sources.length} upstream providers · ${payload.stats.keyless || 0} keyless</p></div></div>
        <div class="grid grid-4" style="margin-bottom:14px">
          <div class="stat"><b>${runtime.total_runs || 0}</b><span>Tool runs</span></div>
          <div class="stat"><b>${runtime.total_errors || 0}</b><span>Errors</span></div>
          <div class="stat"><b>${runtime.error_rate != null ? Math.round(runtime.error_rate * 100) + '%' : '—'}</b><span>Error rate</span></div>
          <div class="stat"><b>${payload.stats.total || 0}</b><span>Registered</span></div>
        </div>
        <table class="table"><thead><tr><th>Source</th><th>Auth</th><th>Mode</th><th>Used by</th><th>Rate limit</th></tr></thead><tbody>
          ${state.sources.map((source) => `<tr><td><strong>${esc(source.name)}</strong><br><code>${esc(source.id)}</code></td><td>${badge(source.auth, source.auth === 'none' ? 'jade' : 'champagne')}</td><td>${esc(source.mode)}</td><td>${esc((source.used_by || []).join(', '))}</td><td class="muted">${esc(source.rate_limit || '—')}</td></tr>`).join('')}
        </tbody></table>
      </div>`;
    } catch (error) {
      $('#view').innerHTML = errorCard(error);
    }
  }

  /* ---------------------------------------------------------------- startup */
  function bindShell() {
    $$('.nav-item[data-view]').forEach((item) => item.addEventListener('click', () => setView(item.dataset.view)));
    $('#refresh').addEventListener('click', () => setView(state.view));
    const keyInput = $('#api-key');
    const saved = localStorage.getItem('bb_api_key');
    if (saved) keyInput.value = saved;
    keyInput.addEventListener('change', () => {
      const value = keyInput.value.trim();
      if (value) localStorage.setItem('bb_api_key', value);
      else localStorage.removeItem('bb_api_key');
      refreshHealth();
      toast(value ? 'API key saved locally.' : 'API key cleared.', 'ok');
    });
    refreshHealth();
  }

  bindShell();
  setView('overview');
})();
