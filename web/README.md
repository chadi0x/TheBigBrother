# The Big Brother — VX.3 React Console

Vite + React 19 + TypeScript console served at **`/v3/`**. It uses the VX.2 API
(`/api/v2`) and shares the same SQLite cases, watchlists and reports.

## Development

```bash
cd web
npm install
npm run dev
```

The dev server proxies `/api` to `http://127.0.0.1:8000`, so run the backend
first:

```bash
python3 -m uvicorn the_big_brother.gui.main:app --host 0.0.0.0 --port 8000 --reload
```

Open `http://localhost:5173/v3/`.

## Build

```bash
npm run typecheck
npm run build
```

`vite.config.ts` sets `base: '/v3/'`, so the output expects to be served under
`/v3/`.

## Ship the built console

```bash
rm -rf ../the_big_brother/gui/static/v3
cp -R dist ../the_big_brother/gui/static/v3
```

The Docker image builds this app in a Node stage and copies the result to
`/app/the_big_brother/gui/static/v3`.

## Pages

- **Overview** — health, quick domain investigation, recent cases, quick tools
- **Tools** — search/filter, generated forms, file inputs, result envelope
- **Cases** — create, runs, evidence graph, notes, MD/HTML/JSON/CSV/STIX/MISP/PDF reports
- **Watchlists** — create, run, history/diffs, delete
- **Sources** — provider registry and runtime health

## API key

Local installs need no key. For a protected API, enter the `X-API-Key` value in
the sidebar; it is stored only in `localStorage`.
