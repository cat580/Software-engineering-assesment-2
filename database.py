import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "vault.db")

def get_connection() -> sqlite3.Connection:
    return sqlite3.connect(DB_PATH)

def init_db():
    with get_connection() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS admin (
                id       INTEGER PRIMARY KEY CHECK (id = 1),
                hash     TEXT NOT NULL,
                kdf_salt BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS entries (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                title      BLOB NOT NULL,
                username   BLOB,
                password   BLOB,
                notes      BLOB,
                category   BLOB,
                created_at TEXT DEFAULT (datetime('now'))
            );
        """)
        # migrate existing vault.db that pre-dates the category column
        cols = [r[1] for r in conn.execute("PRAGMA table_info(entries)").fetchall()]
        if "category" not in cols:
            conn.execute("ALTER TABLE entries ADD COLUMN category BLOB")
