import type { CSSProperties } from 'react';
import type { Risk } from '../types';

export function RiskRing({ risk }: { risk: Risk }) {
  const score = Number(risk?.score) || 0;
  const color = score >= 70 ? 'var(--red)' : score >= 35 ? 'var(--amber)' : 'var(--jade)';
  return (
    <div className="risk-ring" style={{ '--pct': score, '--ring': color } as CSSProperties}>
      <div>
        <span>{score}</span>
        <small>{risk?.grade || '?'}</small>
      </div>
    </div>
  );
}
