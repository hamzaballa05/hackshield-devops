import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class StateDB:
    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tickets (
                    work_item_id      INTEGER PRIMARY KEY,
                    last_hash         TEXT NOT NULL,
                    status            TEXT NOT NULL,
                    app_name          TEXT,
                    pipeline_run_id   INTEGER,
                    front_url         TEXT,
                    api_url           TEXT,
                    llm_calls         INTEGER NOT NULL DEFAULT 0,
                    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    updated_at        TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bot_comments (
                    comment_id   INTEGER PRIMARY KEY,
                    work_item_id INTEGER NOT NULL,
                    created_at   TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS deployments (
                    app_name     TEXT PRIMARY KEY,
                    work_item_id INTEGER NOT NULL,
                    public_ip    TEXT,
                    front_url    TEXT,
                    api_url      TEXT,
                    environment  TEXT NOT NULL DEFAULT 'prod',
                    ttl_hours    INTEGER,
                    expires_at   TEXT,
                    status       TEXT NOT NULL,
                    deployed_at  TEXT NOT NULL,
                    destroyed_at TEXT
                );

                CREATE TABLE IF NOT EXISTS poll_metrics (
                    id              INTEGER PRIMARY KEY CHECK (id = 1),
                    checks_total    INTEGER NOT NULL DEFAULT 0,
                    cache_hits      INTEGER NOT NULL DEFAULT 0,
                    llm_calls_total INTEGER NOT NULL DEFAULT 0
                );

                INSERT OR IGNORE INTO poll_metrics (id, checks_total, cache_hits, llm_calls_total)
                VALUES (1, 0, 0, 0);
                """
            )
            self._ensure_deployment_columns()

    def _ensure_deployment_columns(self) -> None:
        existing_cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(deployments)").fetchall()
        }
        migrations = (
            ("environment", "ALTER TABLE deployments ADD COLUMN environment TEXT NOT NULL DEFAULT 'prod'"),
            ("ttl_hours", "ALTER TABLE deployments ADD COLUMN ttl_hours INTEGER"),
            ("expires_at", "ALTER TABLE deployments ADD COLUMN expires_at TEXT"),
        )
        for col_name, ddl in migrations:
            if col_name not in existing_cols:
                self._conn.execute(ddl)

    def get_ticket(self, work_item_id: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM tickets WHERE work_item_id = ?", (work_item_id,)
        ).fetchone()
        return dict(row) if row else None

    def record_ticket_check(self, cache_hit: bool) -> None:
        with self._conn:
            self._conn.execute(
                """
                UPDATE poll_metrics
                SET checks_total = checks_total + 1,
                    cache_hits = cache_hits + ?
                WHERE id = 1
                """,
                (1 if cache_hit else 0,),
            )

    def record_llm_usage(
        self, work_item_id: int, content_hash: str, prompt_tokens: int, completion_tokens: int
    ) -> None:
        now = _utc_now()
        with self._conn:
            existing = self.get_ticket(work_item_id)
            if existing is None:
                self._conn.execute(
                    """
                    INSERT INTO tickets (
                        work_item_id, last_hash, status, llm_calls, prompt_tokens, completion_tokens, updated_at
                    ) VALUES (?, ?, 'analyzing', 1, ?, ?, ?)
                    """,
                    (work_item_id, content_hash, prompt_tokens, completion_tokens, now),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET llm_calls = llm_calls + 1,
                        prompt_tokens = prompt_tokens + ?,
                        completion_tokens = completion_tokens + ?,
                        updated_at = ?
                    WHERE work_item_id = ?
                    """,
                    (prompt_tokens, completion_tokens, now, work_item_id),
                )
            self._conn.execute(
                "UPDATE poll_metrics SET llm_calls_total = llm_calls_total + 1 WHERE id = 1"
            )

    def upsert_ticket(
        self,
        work_item_id: int,
        last_hash: str,
        status: str,
        app_name: str | None = None,
        pipeline_run_id: int | None = None,
        front_url: str | None = None,
        api_url: str | None = None,
    ) -> None:
        now = _utc_now()
        with self._conn:
            existing = self.get_ticket(work_item_id)
            if existing is None:
                self._conn.execute(
                    """
                    INSERT INTO tickets (
                        work_item_id, last_hash, status, app_name, pipeline_run_id, front_url, api_url, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        work_item_id,
                        last_hash,
                        status,
                        app_name,
                        pipeline_run_id,
                        front_url,
                        api_url,
                        now,
                    ),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE tickets
                    SET last_hash = ?,
                        status = ?,
                        app_name = COALESCE(?, app_name),
                        pipeline_run_id = COALESCE(?, pipeline_run_id),
                        front_url = COALESCE(?, front_url),
                        api_url = COALESCE(?, api_url),
                        updated_at = ?
                    WHERE work_item_id = ?
                    """,
                    (
                        last_hash,
                        status,
                        app_name,
                        pipeline_run_id,
                        front_url,
                        api_url,
                        now,
                        work_item_id,
                    ),
                )

    def register_bot_comment(self, work_item_id: int, comment_id: int | None) -> None:
        if not comment_id:
            return
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO bot_comments (comment_id, work_item_id, created_at) VALUES (?, ?, ?)",
                (comment_id, work_item_id, _utc_now()),
            )

    def get_bot_comment_ids(self, work_item_id: int) -> set[int]:
        rows = self._conn.execute(
            "SELECT comment_id FROM bot_comments WHERE work_item_id = ?", (work_item_id,)
        ).fetchall()
        return {int(r["comment_id"]) for r in rows}

    def list_active_deployments(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM deployments WHERE status = 'active' ORDER BY deployed_at ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def oldest_active_deployment(self, exclude_app: str | None = None) -> dict[str, Any] | None:
        for dep in self.list_active_deployments():
            if exclude_app and dep["app_name"] == exclude_app:
                continue
            return dep
        return None

    def get_active_deployment(self, app_name: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT * FROM deployments WHERE app_name = ? AND status = 'active'",
            (app_name,),
        ).fetchone()
        return dict(row) if row else None

    def list_expired_deployments(self, now_iso: str | None = None) -> list[dict[str, Any]]:
        cutoff = now_iso or _utc_now()
        rows = self._conn.execute(
            """
            SELECT * FROM deployments
            WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?
            ORDER BY expires_at ASC
            """,
            (cutoff,),
        ).fetchall()
        return [dict(r) for r in rows]

    def mark_deployed(
        self,
        app_name: str,
        work_item_id: int,
        public_ip: str,
        front_url: str,
        api_url: str,
        environment: str = "prod",
        ttl_hours: int | None = None,
    ) -> None:
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        expires_at = (
            (now_dt + timedelta(hours=ttl_hours)).isoformat() if ttl_hours is not None else None
        )
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO deployments (
                    app_name, work_item_id, public_ip, front_url, api_url,
                    environment, ttl_hours, expires_at, status, deployed_at, destroyed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, NULL)
                ON CONFLICT(app_name) DO UPDATE SET
                    work_item_id = excluded.work_item_id,
                    public_ip = excluded.public_ip,
                    front_url = excluded.front_url,
                    api_url = excluded.api_url,
                    environment = excluded.environment,
                    ttl_hours = excluded.ttl_hours,
                    expires_at = excluded.expires_at,
                    status = 'active',
                    deployed_at = excluded.deployed_at,
                    destroyed_at = NULL
                """,
                (
                    app_name,
                    work_item_id,
                    public_ip,
                    front_url,
                    api_url,
                    environment,
                    ttl_hours,
                    expires_at,
                    now,
                ),
            )

    def mark_destroyed(self, app_name: str) -> None:
        with self._conn:
            self._conn.execute(
                "UPDATE deployments SET status = 'destroyed', destroyed_at = ? WHERE app_name = ?",
                (_utc_now(), app_name),
            )

    def get_finops_summary(self) -> dict[str, Any]:
        poll = dict(self._conn.execute("SELECT * FROM poll_metrics WHERE id = 1").fetchone())
        tok = dict(
            self._conn.execute(
                """
                SELECT COALESCE(SUM(prompt_tokens), 0) AS prompt_tokens,
                       COALESCE(SUM(completion_tokens), 0) AS completion_tokens
                FROM tickets
                """
            ).fetchone()
        )
        active = self.list_active_deployments()
        checks = poll["checks_total"]
        hits = poll["cache_hits"]
        return {
            "checks_total": checks,
            "cache_hits": hits,
            "cache_hit_rate_pct": round((hits / checks) * 100, 1) if checks else 0.0,
            "llm_calls_total": poll["llm_calls_total"],
            "prompt_tokens": tok["prompt_tokens"],
            "completion_tokens": tok["completion_tokens"],
            "total_tokens": tok["prompt_tokens"] + tok["completion_tokens"],
            "active_vms": len(active),
            "active_vcpus": len(active) * 2,
        }

    def close(self) -> None:
        self._conn.close()
