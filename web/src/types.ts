export type InputField = {
  name: string;
  label: string;
  placeholder?: string;
  type?: string;
  required?: boolean;
  default?: unknown;
  options?: string[];
  hint?: string;
};

export type ToolSpec = {
  id: string;
  name: string;
  pack: string;
  description: string;
  inputs: InputField[];
  mode: string;
  auth: string;
  risk: string;
  tags: string[];
  cache_ttl: number;
  requires_authorization?: boolean;
  sample?: string;
  sources?: string[];
};

export type Finding = {
  id?: string;
  severity: string;
  title: string;
  detail?: string;
  recommendation?: string;
  confidence?: number;
};

export type Risk = { score: number; tier: string; grade: string; confidence?: number };

export type SourceRef = { name?: string; status?: string; url?: string };

export type Envelope = {
  status: string;
  tool: string;
  target: string;
  elapsed_ms: number;
  risk: Risk;
  summary: string;
  findings: Finding[];
  entities: { type: string; value: string; label?: string; confidence?: number }[];
  iocs: { type: string; value: string; confidence?: number }[];
  sources: (SourceRef | string)[];
  data: Record<string, unknown>;
  notes?: string[];
  error?: string;
};

export type CaseSummary = {
  id: string;
  name: string;
  target?: string;
  run_count?: number;
  entity_count?: number;
  finding_count?: number;
  created_at?: string;
  updated_at?: string;
};

export type RunSummary = {
  id: string;
  tool: string;
  target: string;
  status: string;
  risk_score: number;
  grade?: string;
  created_at: string;
};

export type GraphNode = {
  id: string;
  type: string;
  value: string;
  label: string;
  confidence: number;
};

export type GraphEdge = {
  id: string;
  source: string;
  target: string;
  relation: string;
  confidence: number;
};

export type Graph = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  node_count: number;
  edge_count: number;
};

export type Watchlist = {
  id: string;
  name: string;
  target: string;
  tool: string;
  interval_seconds: number;
  enabled: boolean;
  snapshot_count?: number;
  last_status?: string;
  last_run_at?: string;
  params?: Record<string, unknown>;
  channels?: unknown[];
};

export type WatchSnapshot = {
  id: string;
  created_at: string;
  diff: { summary?: string; risk_before?: number; risk_after?: number };
};

export type Health = {
  status: string;
  core_version: string;
  tools: { total: number; packs: number; keyless: number; active: number; local: number; legacy: number };
  runtime: { total_runs: number; total_errors: number; error_rate: number };
};

export type Source = {
  id: string;
  name: string;
  auth: string;
  mode: string;
  rate_limit?: string;
  used_by?: string[];
};
