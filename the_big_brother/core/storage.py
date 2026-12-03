"""SQLite-backed case storage and evidence graph.

Standard-library only. Designed for the single-user / self-hosted default; the
same schema maps cleanly to Postgres later. Large payloads can move to object
storage behind the same API without changing callers.
"""
from __future__ import annotations

import json
import os
import pathlib
import sqlite3
import threading
import uuid
from typing import Any, Dict, List, Optional

from .models import ResultEnvelope, now_iso

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    tool TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    risk_score INTEGER NOT NULL DEFAULT 0,
    grade TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    envelope_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_runs_case ON runs(case_id, created_at);

CREATE TABLE IF NOT EXISTS entities (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE (case_id, type, value),
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_entities_case ON entities(case_id, type);

CREATE TABLE IF NOT EXISTS edges (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    relation TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0,
    run_id TEXT,
    UNIQUE (case_id, source, target, relation),
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_edges_case ON edges(case_id);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    recommendation TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0,
    evidence_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_findings_case ON findings(case_id, severity);

CREATE TABLE IF NOT EXISTS iocs (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    type TEXT NOT NULL,
    value TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0,
    tags_json TEXT NOT NULL DEFAULT '[]',
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_iocs_case ON iocs(case_id, type);

CREATE TABLE IF NOT EXISTS notes (
    id TEXT PRIMARY KEY,
    case_id TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS watchlists (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    tool TEXT NOT NULL,
    params_json TEXT NOT NULL DEFAULT '{}',
    interval_seconds INTEGER NOT NULL DEFAULT 86400,
    channels_json TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_run_at TEXT,
    last_status TEXT
);

CREATE TABLE IF NOT EXISTS watchlist_snapshots (
    id TEXT PRIMARY KEY,
    watchlist_id TEXT NOT NULL,
    envelope_json TEXT NOT NULL,
    diff_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY (watchlist_id) REFERENCES watchlists(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_watchlist_snapshots ON watchlist_snapshots(watchlist_id, created_at);
"""


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    return {key: row[key] for key in row.keys()}


class CaseStore:
    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or os.environ.get("BB_DATABASE_PATH", "data/bb.db")
        self._lock = threading.RLock()
        if self.path != ":memory:":
            parent = pathlib.Path(self.path).expanduser().resolve().parent
            parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA)
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ cases
    def create_case(self, name: str, description: str = "", target: str = "") -> Dict[str, Any]:
        name = (name or "").strip()
        if not name:
            raise ValueError("case name is required")
        case_id = _new_id("case")
        timestamp = now_iso()
        with self._lock:
            self._conn.execute(
                "INSERT INTO cases (id, name, description, target, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                (case_id, name, description or "", target or "", timestamp, timestamp),
            )
            self._conn.commit()
        return self.get_case(case_id) or {}

    def list_cases(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT c.*,
                       (SELECT COUNT(*) FROM runs r WHERE r.case_id = c.id) AS run_count,
                       (SELECT COUNT(*) FROM entities e WHERE e.case_id = c.id) AS entity_count
                FROM cases c
                ORDER BY c.updated_at DESC
                LIMIT ?
                """,
                (max(1, min(1000, int(limit))),),
            ).fetchall()
        return [_row_to_dict(row) for row in rows]

    def get_case(self, case_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT c.*,
                       (SELECT COUNT(*) FROM runs r WHERE r.case_id = c.id) AS run_count,
                       (SELECT COUNT(*) FROM entities e WHERE e.case_id = c.id) AS entity_count,
                       (SELECT COUNT(*) FROM findings f WHERE f.case_id = c.id) AS finding_count
                FROM cases c WHERE c.id = ?
                """,
                (case_id,),
            ).fetchone()
        return _row_to_dict(row) if row else None

    def delete_case(self, case_id: str) -> bool:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
            self._conn.commit()
        return cursor.rowcount > 0

    def touch_case(self, case_id: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (now_iso(), case_id))
            self._conn.commit()

    # ------------------------------------------------------------------- runs
    def add_run(self, case_id: str, result: ResultEnvelope, *, run_id: Optional[str] = None) -> Dict[str, Any]:
        case = self.get_case(case_id)
        if not case:
            raise ValueError(f"unknown case: {case_id}")
        run_id = run_id or _new_id("run")
        timestamp = result.generated_at or now_iso()
        payload = result.to_dict()
        case_target = str(case.get("target") or "")
        run_target = result.target or case_target or "unknown"
        if not case_target and result.target:
            case_target = result.target
        with self._lock:
            if case_target and case.get("target") != case_target:
                self._conn.execute(
                    "UPDATE cases SET target = ? WHERE id = ?",
                    (case_target, case_id),
                )
            self._conn.execute(
                """
                INSERT INTO runs (id, case_id, tool, target, status, risk_score, grade, summary, envelope_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    case_id,
                    result.tool,
                    run_target,
                    result.status,
                    int(result.risk.score),
                    result.risk.grade,
                    result.summary,
                    json.dumps(payload, ensure_ascii=False),
                    timestamp,
                ),
            )
            case_root_id = self._upsert_entity(
                case_id,
                "target",
                case_target or run_target,
                label=case_target or run_target,
                confidence=1.0,
                attributes={"kind": "case_root"},
            )
            if run_target != (case_target or run_target):
                root_id = self._upsert_entity(
                    case_id,
                    "target",
                    run_target,
                    label=run_target,
                    confidence=1.0,
                    attributes={"kind": "run_root"},
                )
                self._upsert_edge(case_id, case_root_id, root_id, "investigates", 1.0, run_id)
            else:
                root_id = case_root_id
            for entity in result.entities:
                if not entity.value:
                    continue
                db_id = self._upsert_entity(
                    case_id,
                    entity.type,
                    entity.value,
                    label=entity.label or entity.value,
                    confidence=entity.confidence,
                    attributes=entity.attributes,
                )
                self._upsert_edge(case_id, root_id, db_id, "observed", entity.confidence, run_id)
            for ioc in result.iocs:
                if not ioc.value:
                    continue
                db_id = self._upsert_entity(
                    case_id,
                    ioc.type,
                    ioc.value,
                    label=ioc.value,
                    confidence=ioc.confidence,
                    attributes={"kind": "ioc"},
                )
                self._upsert_edge(case_id, root_id, db_id, "indicator", ioc.confidence, run_id)
                self._conn.execute(
                    "INSERT INTO iocs (id, case_id, run_id, type, value, confidence, tags_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        _new_id("ioc"),
                        case_id,
                        run_id,
                        ioc.type,
                        ioc.value,
                        float(ioc.confidence),
                        json.dumps(ioc.tags, ensure_ascii=False),
                    ),
                )
            for finding in result.findings:
                self._conn.execute(
                    """
                    INSERT INTO findings (id, case_id, run_id, severity, title, detail, recommendation, confidence, evidence_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding.id or _new_id("fnd"),
                        case_id,
                        run_id,
                        finding.severity,
                        finding.title,
                        finding.detail,
                        finding.recommendation,
                        float(finding.confidence),
                        json.dumps(finding.evidence_ids, ensure_ascii=False),
                    ),
                )
            self._conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (timestamp, case_id))
            self._conn.commit()
        return self.get_run(run_id) or {}

    def list_runs(self, case_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, case_id, tool, target, status, risk_score, grade, summary, created_at
                FROM runs WHERE case_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (case_id, max(1, min(1000, int(limit)))),
            ).fetchall()
        return [_row_to_dict(row) for row in rows]

    def get_run(self, run_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if not row:
            return None
        data = _row_to_dict(row)
        try:
            data["envelope"] = json.loads(data.pop("envelope_json"))
        except Exception:
            data["envelope"] = None
        return data

    # ------------------------------------------------------------------ graph
    def get_graph(self, case_id: str) -> Dict[str, Any]:
        with self._lock:
            entities = self._conn.execute(
                "SELECT * FROM entities WHERE case_id = ? ORDER BY type, value", (case_id,)
            ).fetchall()
            edges = self._conn.execute(
                "SELECT * FROM edges WHERE case_id = ? ORDER BY relation", (case_id,)
            ).fetchall()
        nodes = [
            {
                "id": row["id"],
                "type": row["type"],
                "value": row["value"],
                "label": row["label"] or row["value"],
                "confidence": row["confidence"],
                "attributes": _loads(row["attributes_json"], {}),
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
            }
            for row in entities
        ]
        return {
            "case_id": case_id,
            "nodes": nodes,
            "edges": [
                {
                    "id": row["id"],
                    "source": row["source"],
                    "target": row["target"],
                    "relation": row["relation"],
                    "confidence": row["confidence"],
                    "run_id": row["run_id"],
                }
                for row in edges
            ],
            "node_count": len(nodes),
            "edge_count": len(edges),
        }

    # ------------------------------------------------------------------ notes
    def add_note(self, case_id: str, body: str) -> Dict[str, Any]:
        body = (body or "").strip()
        if not body:
            raise ValueError("note body is required")
        note = {"id": _new_id("note"), "case_id": case_id, "body": body, "created_at": now_iso()}
        with self._lock:
            self._conn.execute(
                "INSERT INTO notes (id, case_id, body, created_at) VALUES (?, ?, ?, ?)",
                (note["id"], case_id, note["body"], note["created_at"]),
            )
            self._conn.execute("UPDATE cases SET updated_at = ? WHERE id = ?", (note["created_at"], case_id))
            self._conn.commit()
        return note

    def list_notes(self, case_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM notes WHERE case_id = ? ORDER BY created_at DESC", (case_id,)
            ).fetchall()
        return [_row_to_dict(row) for row in rows]

    def list_findings(self, case_id: str, limit: int = 500) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT f.*, r.tool, r.target
                FROM findings f JOIN runs r ON r.id = f.run_id
                WHERE f.case_id = ?
                ORDER BY CASE f.severity
                    WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                    f.rowid DESC
                LIMIT ?
                """,
                (case_id, max(1, min(5000, int(limit)))),
            ).fetchall()
        return [_row_to_dict(row) for row in rows]

    def list_iocs(self, case_id: str, limit: int = 1000) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM iocs WHERE case_id = ? ORDER BY type, value LIMIT ?",
                (case_id, max(1, min(10000, int(limit)))),
            ).fetchall()
        return [_row_to_dict(row) for row in rows]

    # -------------------------------------------------------------- watchlists
    def create_watchlist(
        self,
        name: str,
        target: str,
        tool: str,
        *,
        params: Optional[Dict[str, Any]] = None,
        interval_seconds: int = 86400,
        channels: Optional[List[Any]] = None,
        enabled: bool = True,
    ) -> Dict[str, Any]:
        name = (name or "").strip()
        tool = (tool or "").strip()
        if not name:
            raise ValueError("watchlist name is required")
        if not tool:
            raise ValueError("watchlist tool is required")
        watchlist_id = _new_id("watch")
        timestamp = now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO watchlists
                (id, name, target, tool, params_json, interval_seconds, channels_json, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    watchlist_id,
                    name,
                    target or "",
                    tool,
                    json.dumps(params or {}, ensure_ascii=False),
                    max(60, int(interval_seconds or 86400)),
                    json.dumps(channels or [], ensure_ascii=False),
                    1 if enabled else 0,
                    timestamp,
                    timestamp,
                ),
            )
            self._conn.commit()
        return self.get_watchlist(watchlist_id) or {}

    def list_watchlists(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT w.*,
                       (SELECT COUNT(*) FROM watchlist_snapshots s WHERE s.watchlist_id = w.id) AS snapshot_count
                FROM watchlists w ORDER BY w.updated_at DESC LIMIT ?
                """,
                (max(1, min(1000, int(limit))),),
            ).fetchall()
        return [self._watchlist_row(row) for row in rows]

    def get_watchlist(self, watchlist_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT w.*,
                       (SELECT COUNT(*) FROM watchlist_snapshots s WHERE s.watchlist_id = w.id) AS snapshot_count
                FROM watchlists w WHERE w.id = ?
                """,
                (watchlist_id,),
            ).fetchone()
        return self._watchlist_row(row) if row else None

    def update_watchlist(self, watchlist_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
        if not self.get_watchlist(watchlist_id):
            return None
        allowed = {"name", "target", "tool", "interval_seconds", "enabled"}
        updates: List[str] = []
        values: List[Any] = []
        for key in allowed:
            if key not in fields:
                continue
            value = fields[key]
            if key == "interval_seconds":
                value = max(60, int(value or 86400))
            elif key == "enabled":
                value = 1 if value else 0
            updates.append(f"{key} = ?")
            values.append(value)
        if "params" in fields:
            updates.append("params_json = ?")
            values.append(json.dumps(fields["params"] or {}, ensure_ascii=False))
        if "channels" in fields:
            updates.append("channels_json = ?")
            values.append(json.dumps(fields["channels"] or [], ensure_ascii=False))
        if not updates:
            return self.get_watchlist(watchlist_id)
        updates.append("updated_at = ?")
        values.append(now_iso())
        values.append(watchlist_id)
        with self._lock:
            self._conn.execute(f"UPDATE watchlists SET {', '.join(updates)} WHERE id = ?", values)
            self._conn.commit()
        return self.get_watchlist(watchlist_id)

    def delete_watchlist(self, watchlist_id: str) -> bool:
        with self._lock:
            cursor = self._conn.execute("DELETE FROM watchlists WHERE id = ?", (watchlist_id,))
            self._conn.commit()
        return cursor.rowcount > 0

    def add_watchlist_snapshot(
        self,
        watchlist_id: str,
        result: ResultEnvelope,
        diff: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not self.get_watchlist(watchlist_id):
            raise ValueError(f"unknown watchlist: {watchlist_id}")
        snapshot_id = _new_id("snap")
        timestamp = now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO watchlist_snapshots (id, watchlist_id, envelope_json, diff_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    watchlist_id,
                    json.dumps(result.to_dict(), ensure_ascii=False),
                    json.dumps(diff or {}, ensure_ascii=False),
                    timestamp,
                ),
            )
            self._conn.execute(
                "UPDATE watchlists SET last_run_at = ?, last_status = ?, updated_at = ? WHERE id = ?",
                (timestamp, result.status, timestamp, watchlist_id),
            )
            self._conn.commit()
        return self.get_watchlist_snapshot(snapshot_id) or {}

    def list_watchlist_snapshots(self, watchlist_id: str, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM watchlist_snapshots WHERE watchlist_id = ?
                ORDER BY created_at DESC LIMIT ?
                """,
                (watchlist_id, max(1, min(500, int(limit)))),
            ).fetchall()
        return [self._snapshot_row(row) for row in rows]

    def get_watchlist_snapshot(self, snapshot_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM watchlist_snapshots WHERE id = ?", (snapshot_id,)
            ).fetchone()
        return self._snapshot_row(row) if row else None

    def latest_watchlist_snapshot(self, watchlist_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM watchlist_snapshots WHERE watchlist_id = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (watchlist_id,),
            ).fetchone()
        return self._snapshot_row(row) if row else None

    @staticmethod
    def _watchlist_row(row: sqlite3.Row) -> Dict[str, Any]:
        data = _row_to_dict(row)
        data["params"] = _loads(data.pop("params_json", "{}"), {})
        data["channels"] = _loads(data.pop("channels_json", "[]"), [])
        data["enabled"] = bool(data.get("enabled"))
        return data

    @staticmethod
    def _snapshot_row(row: sqlite3.Row) -> Dict[str, Any]:
        data = _row_to_dict(row)
        data["envelope"] = _loads(data.pop("envelope_json", "{}"), {})
        data["diff"] = _loads(data.pop("diff_json", "{}"), {})
        return data

    # --------------------------------------------------------------- internals
    def _entity_id(self, case_id: str, entity_type: str, value: str) -> str:
        row = self._conn.execute(
            "SELECT id FROM entities WHERE case_id = ? AND type = ? AND value = ?",
            (case_id, entity_type, value),
        ).fetchone()
        return row["id"] if row else ""

    def _upsert_entity(
        self,
        case_id: str,
        entity_type: str,
        value: str,
        *,
        label: str = "",
        confidence: float = 0.0,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> str:
        entity_id = _new_id("ent")
        timestamp = now_iso()
        self._conn.execute(
            """
            INSERT INTO entities (id, case_id, type, value, label, confidence, attributes_json, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(case_id, type, value) DO UPDATE SET
                last_seen = excluded.last_seen,
                confidence = MAX(entities.confidence, excluded.confidence),
                label = CASE WHEN excluded.label != '' THEN excluded.label ELSE entities.label END
            """,
            (
                entity_id,
                case_id,
                entity_type,
                value,
                label,
                float(confidence),
                json.dumps(attributes or {}, ensure_ascii=False),
                timestamp,
                timestamp,
            ),
        )
        return self._entity_id(case_id, entity_type, value) or entity_id

    def _upsert_edge(
        self,
        case_id: str,
        source: str,
        target: str,
        relation: str,
        confidence: float = 0.0,
        run_id: Optional[str] = None,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO edges (id, case_id, source, target, relation, confidence, run_id)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(case_id, source, target, relation) DO UPDATE SET
                confidence = MAX(edges.confidence, excluded.confidence)
            """,
            (
                _new_id("edge"),
                case_id,
                source,
                target,
                relation,
                float(confidence),
                run_id,
            ),
        )


def _loads(value: str, default: Any) -> Any:
    try:
        return json.loads(value)
    except Exception:
        return default


_store: Optional[CaseStore] = None


def get_store() -> CaseStore:
    global _store
    if _store is None:
        _store = CaseStore()
    return _store


def reset_store(path: Optional[str] = None) -> CaseStore:
    global _store
    if _store is not None:
        _store.close()
    _store = CaseStore(path)
    return _store
