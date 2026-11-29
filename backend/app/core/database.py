"""SQLite relational database layer with WAL mode, foreign keys, and thread-local re-entrant transactions."""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Generator, Optional

from app.core.config import DATABASE_PATH

_db_path_override: Optional[Path] = None
_local = threading.local()


def set_db_path(path: Path) -> None:
    """Override the SQLite database path (primarily for isolated environments)."""
    global _db_path_override
    _db_path_override = path


def get_db_path() -> Path:
    """Return the active SQLite database file path."""
    return _db_path_override or DATABASE_PATH


def _connect() -> sqlite3.Connection:
    """Open a WAL-mode SQLite connection with tuned memory cache and foreign keys."""
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA cache_size = -16000;")
    conn.execute("PRAGMA mmap_size = 67108864;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    return conn


@contextmanager
def get_db() -> Generator[sqlite3.Connection, None, None]:
    """Thread-local re-entrant transaction context manager preventing nested SQLite write locks."""
    depth = getattr(_local, "depth", 0)
    conn: Optional[sqlite3.Connection] = getattr(_local, "conn", None)
    if depth > 0 and conn is not None:
        _local.depth = depth + 1
        try:
            yield conn
        finally:
            _local.depth = depth
        return

    conn = _connect()
    _local.conn = conn
    _local.depth = 1
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        _local.depth = 0
        _local.conn = None
        conn.close()
