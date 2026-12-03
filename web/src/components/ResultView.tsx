import { useState } from 'react';
import type { Envelope } from '../types';
import { Badge } from './Badge';
import { RiskRing } from './RiskRing';

function sourceLabel(source: any): string {
  if (typeof source === 'string') return source;
  return `${source?.name || 'source'} · ${source?.status || 'ok'}`;
}

export function ResultView({ result }: { result: Envelope }) {
  const [copied, setCopied] = useState(false);
  const statusTone = result.status === 'error' ? 'red' : result.status === 'degraded' ? 'amber' : 'jade';
  const riskTone = ['CRITICAL', 'HIGH'].includes(result.risk?.tier) ? 'red' : 'champagne';

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(result, null, 2));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  const download = () => {
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${result.tool}-${Date.now()}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="result">
      <div className="result-head">
        <RiskRing risk={result.risk} />
        <div className="result-title">
          <h3>
            {result.tool} <span className="dim mono">→</span> {result.target}
          </h3>
          <div className="row">
            <Badge tone={statusTone}>{result.status}</Badge>
            <Badge tone={riskTone}>{result.risk?.tier || 'UNKNOWN'}</Badge>
            <Badge>{result.elapsed_ms || 0}ms</Badge>
          </div>
        </div>
        <div className="row">
          <button className="btn btn-sm" onClick={copy}>{copied ? 'Copied' : 'Copy JSON'}</button>
          <button className="btn btn-sm" onClick={download}>Download</button>
        </div>
      </div>

      <div className="summary">{result.summary || 'No summary returned.'}</div>
      {result.error && <div className="auth-warning">{result.error}</div>}

      {result.findings?.length > 0 ? (
        <div>
          <h3 className="section-title">Findings</h3>
          <div className="findings">
            {result.findings.map((finding, index) => (
              <div className="finding" key={`${finding.title}-${index}`}>
                <div className="finding-head">
                  <span className={`sev ${finding.severity}`}>{(finding.severity || 'info').toUpperCase()}</span>
                  <strong>{finding.title}</strong>
                </div>
                {finding.detail && <p>{finding.detail}</p>}
                {finding.recommendation && <p className="fix">FIX // {finding.recommendation}</p>}
              </div>
            ))}
          </div>
        </div>
      ) : (
        <p className="muted small">No findings returned.</p>
      )}

      {result.sources?.length > 0 && (
        <div>
          <h3 className="section-title">Sources</h3>
          <div className="row">{result.sources.map((source, index) => <Badge key={index} tone="ice">{sourceLabel(source)}</Badge>)}</div>
        </div>
      )}

      <details>
        <summary>Structured data</summary>
        <pre className="code">{JSON.stringify(result.data || {}, null, 2)}</pre>
      </details>
      <details>
        <summary>Raw envelope</summary>
        <pre className="code">{JSON.stringify(result, null, 2)}</pre>
      </details>
    </div>
  );
}
