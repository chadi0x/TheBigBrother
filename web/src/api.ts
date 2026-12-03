const KEY_STORAGE = 'bb_api_key';

export function getApiKey(): string {
  return localStorage.getItem(KEY_STORAGE) || '';
}

export function setApiKey(value: string): void {
  if (value) localStorage.setItem(KEY_STORAGE, value);
  else localStorage.removeItem(KEY_STORAGE);
}

function headers(extra: Record<string, string> = {}): Record<string, string> {
  const out: Record<string, string> = { Accept: 'application/json', ...extra };
  const key = getApiKey();
  if (key) out['X-API-Key'] = key;
  return out;
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    ...options,
    headers: headers((options.headers as Record<string, string>) || {}),
  });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const payload = await response.json();
      detail = payload.detail || payload.error || payload.summary || detail;
    } catch {
      // ignore
    }
    throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail));
  }
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) return (await response.json()) as T;
  return (await response.text()) as unknown as T;
}

export const api = {
  health: () => request<any>('/api/v2/health'),
  tools: () => request<{ tools: any[]; total: number }>('/api/v2/tools'),
  cases: () => request<{ cases: any[]; total: number }>('/api/v2/cases?limit=100'),
  caseDetail: (id: string) => request<any>(`/api/v2/cases/${encodeURIComponent(id)}`),
  caseRuns: (id: string) => request<any>(`/api/v2/cases/${encodeURIComponent(id)}/runs`),
  caseGraph: (id: string) => request<any>(`/api/v2/cases/${encodeURIComponent(id)}/graph`),
  caseNotes: (id: string) => request<any>(`/api/v2/cases/${encodeURIComponent(id)}/notes`),
  createCase: (payload: Record<string, unknown>) =>
    request<any>('/api/v2/cases', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) }),
  addNote: (id: string, body: string) =>
    request<any>(`/api/v2/cases/${encodeURIComponent(id)}/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ body }),
    }),
  watchlists: () => request<{ watchlists: any[]; total: number }>('/api/v2/watchlists'),
  watchlist: (id: string) => request<any>(`/api/v2/watchlists/${encodeURIComponent(id)}`),
  watchHistory: (id: string) => request<any>(`/api/v2/watchlists/${encodeURIComponent(id)}/history?limit=20`),
  createWatchlist: (payload: Record<string, unknown>) =>
    request<any>('/api/v2/watchlists', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  runWatchlist: (id: string) =>
    request<any>(`/api/v2/watchlists/${encodeURIComponent(id)}/run`, { method: 'POST' }),
  deleteWatchlist: (id: string) =>
    request<any>(`/api/v2/watchlists/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  sources: () => request<{ sources: any[]; stats: any }>('/api/v2/sources'),
  runTool: (id: string, payload: Record<string, unknown>) =>
    request<any>(`/api/v2/tools/${encodeURIComponent(id)}/run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
};

export async function downloadReport(caseId: string, format: string): Promise<void> {
  const response = await fetch(`/api/v2/cases/${encodeURIComponent(caseId)}/report?format=${encodeURIComponent(format)}`, {
    headers: headers(),
  });
  if (!response.ok) throw new Error(`Report failed: HTTP ${response.status}`);
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  const ext: Record<string, string> = { md: 'md', html: 'html', json: 'json', csv: 'csv', stix: 'stix.json', misp: 'misp.json', pdf: 'pdf' };
  link.href = url;
  link.download = `case-${caseId}.${ext[format] || format}`;
  link.click();
  URL.revokeObjectURL(url);
}

export async function readFileBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const value = String(reader.result || '');
      resolve(value.includes(',') ? value.split(',', 2)[1] : value);
    };
    reader.onerror = reject;
    reader.readAsDataURL(file);
  });
}
