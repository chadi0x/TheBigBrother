import type { Graph } from '../types';

const COLORS: Record<string, string> = {
  target: 'var(--jade)',
  domain: 'var(--champagne)',
  ip: 'var(--ice)',
  email: 'var(--violet)',
  url: 'var(--champagne)',
  cve: 'var(--red)',
};

export function GraphView({ graph }: { graph: Graph }) {
  const nodes = (graph?.nodes || []).slice(0, 28);
  if (!nodes.length) return <div className="empty">No entities yet. Run a tool with this case id.</div>;
  const width = 760;
  const height = 320;
  const center = nodes.find((node) => node.type === 'target') || nodes[0];
  const others = nodes.filter((node) => node.id !== center.id);
  const radius = Math.min(135, 90 + others.length * 3);
  const positions: Record<string, [number, number]> = { [center.id]: [width / 2, height / 2] };
  others.forEach((node, index) => {
    const angle = (Math.PI * 2 * index) / Math.max(1, others.length) - Math.PI / 2;
    positions[node.id] = [width / 2 + Math.cos(angle) * radius, height / 2 + Math.sin(angle) * radius];
  });
  const edges = (graph.edges || []).filter((edge) => positions[edge.source] && positions[edge.target]);

  return (
    <svg className="graph" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Evidence graph">
      {edges.map((edge) => {
        const [x1, y1] = positions[edge.source];
        const [x2, y2] = positions[edge.target];
        return <line key={edge.id} x1={x1} y1={y1} x2={x2} y2={y2} stroke="#203040" strokeWidth={1} />;
      })}
      {nodes.map((node) => {
        const [x, y] = positions[node.id];
        const color = COLORS[node.type] || 'var(--muted)';
        const label = String(node.label || node.value).slice(0, 26);
        return (
          <g key={node.id}>
            <circle cx={x} cy={y} r={node.id === center.id ? 9 : 6} fill={color} opacity={0.9} />
            <text x={x + 9} y={y + 3}>{label}</text>
          </g>
        );
      })}
    </svg>
  );
}
