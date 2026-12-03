import { useState } from 'react';
import type { ChangeEvent, FormEvent } from 'react';
import { api, readFileBase64 } from '../api';
import type { Envelope, InputField, ToolSpec } from '../types';
import { ResultView } from './ResultView';

export function ToolForm({ tool }: { tool: ToolSpec }) {
  const [values, setValues] = useState<Record<string, any>>({});
  const [file, setFile] = useState<File | null>(null);
  const [authorized, setAuthorized] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<Envelope | null>(null);

  const update = (name: string, value: any) => setValues((current) => ({ ...current, [name]: value }));

  const onFile = (event: ChangeEvent<HTMLInputElement>) => {
    const selected = event.target.files?.[0] || null;
    setFile(selected);
    if (selected && tool.inputs.some((field) => field.name === 'filename') && !values.filename) {
      update('filename', selected.name);
    }
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError('');
    if (tool.requires_authorization && !authorized) {
      setError('Confirm you have explicit permission before running this tool.');
      return;
    }
    setLoading(true);
    try {
      const payload: Record<string, unknown> = {};
      for (const field of tool.inputs) {
        if (field.type === 'file') {
          if (!file) {
            if (field.required) throw new Error('Choose a file first.');
            continue;
          }
          payload[field.name] = await readFileBase64(file);
          continue;
        }
        const value = values[field.name];
        if (field.type === 'toggle') {
          payload[field.name] = Boolean(value);
          continue;
        }
        const text = String(value ?? '').trim();
        if (!text && !field.required) continue;
        payload[field.name] = field.type === 'number' ? Number(text) : text;
      }
      if (tool.requires_authorization) payload.authorized = authorized;
      const response = await api.runTool(tool.id, payload);
      setResult(response);
    } catch (err: any) {
      setError(err?.message || String(err));
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>{tool.name}</h2>
          <p>{tool.description}</p>
        </div>
        <code className="tool-id">{tool.id}</code>
      </div>
      <div className="row" style={{ marginBottom: 12 }}>
        <span className="chip champagne">{tool.pack}</span>
        <span className={`chip ${tool.mode === 'active' ? 'amber' : tool.mode === 'local' ? 'violet' : 'jade'}`}>{tool.mode}</span>
        <span className="chip ice">{tool.auth === 'none' ? 'keyless' : tool.auth}</span>
        <span className="chip">cache {tool.cache_ttl}s</span>
      </div>
      {tool.requires_authorization && (
        <div className="auth-warning">This tool actively probes a target or handles person data. Confirm you have explicit permission.</div>
      )}
      <form onSubmit={submit}>
        {tool.inputs.map((field) => (
          <Field key={field.name} field={field} value={values[field.name]} onChange={(value) => update(field.name, value)} onFile={onFile} />
        ))}
        {tool.requires_authorization && (
          <label className="field-toggle">
            <input type="checkbox" checked={authorized} onChange={(event) => setAuthorized(event.target.checked)} />
            <span>I have permission to test this target</span>
          </label>
        )}
        <div className="row" style={{ marginTop: 8 }}>
          <button className="btn btn-accent" type="submit" disabled={loading}>
            {loading ? 'Running…' : `Run ${tool.name}`}
          </button>
          {tool.sources && tool.sources.length > 0 && <span className="small dim">Sources: {tool.sources.join(' · ')}</span>}
        </div>
      </form>
      {error && <div className="auth-warning" style={{ marginTop: 12 }}>{error}</div>}
      {result && (
        <div style={{ marginTop: 16 }}>
          <ResultView result={result} />
        </div>
      )}
    </div>
  );
}

function Field({
  field,
  value,
  onChange,
  onFile,
}: {
  field: InputField;
  value: any;
  onChange: (value: any) => void;
  onFile: (event: ChangeEvent<HTMLInputElement>) => void;
}) {
  const hint = field.hint ? <span className="hint">{field.hint}</span> : null;
  if (field.type === 'toggle') {
    return (
      <label className="field-toggle">
        <input type="checkbox" checked={Boolean(value)} onChange={(event) => onChange(event.target.checked)} />
        <span>{field.label}</span>
      </label>
    );
  }
  if (field.type === 'file') {
    return (
      <div className="field">
        <label>{field.label}</label>
        <input className="input" type="file" onChange={onFile} required={field.required} />
        {hint}
      </div>
    );
  }
  if (field.type === 'textarea') {
    return (
      <div className="field">
        <label>{field.label}</label>
        <textarea value={value ?? ''} placeholder={field.placeholder} onChange={(event) => onChange(event.target.value)} required={field.required} />
        {hint}
      </div>
    );
  }
  if (field.type === 'select') {
    return (
      <div className="field">
        <label>{field.label}</label>
        <select value={value ?? field.default ?? ''} onChange={(event) => onChange(event.target.value)}>
          {(field.options || []).map((option) => <option key={option} value={option}>{option}</option>)}
        </select>
        {hint}
      </div>
    );
  }
  return (
    <div className="field">
      <label>{field.label}</label>
      <input
        className="input"
        type={field.type === 'number' ? 'number' : field.type === 'password' ? 'password' : 'text'}
        value={value ?? field.default ?? ''}
        placeholder={field.placeholder}
        onChange={(event) => onChange(event.target.value)}
        required={field.required}
        autoComplete="off"
      />
      {hint}
    </div>
  );
}
