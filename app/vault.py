import sqlite3
from datetime import datetime, timezone
from typing import List, Optional

from app.ciphers.modern import aes_encrypt, aes_decrypt


# ── SQL statements ──────────────────────────────────────────────

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS credentials (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    service            TEXT NOT NULL,
    username           TEXT NOT NULL,
    encrypted_password BLOB NOT NULL,
    created_at         TEXT NOT NULL
);
"""


class VaultManager:

    def __init__(self, db_path: str, key: bytes):
        self.db_path = db_path
        self._key = key
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute(CREATE_TABLE_SQL)
        conn.commit()
        conn.close()

    def _get_conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _now() -> str:
        return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    # ── CRUD Operations ──────────────────────────────────────────

    def add_entry(self, service: str, username: str, password: str) -> int:
        # Encrypt the password BEFORE storing
        encrypted = aes_encrypt(password, self._key)

        conn = self._get_conn()
        try:
            # SECURITY: Parameterized query - immune to SQL injection
            cursor = conn.execute(
                """INSERT INTO credentials (service, username, encrypted_password, created_at)
                   VALUES (?, ?, ?, ?)""",
                (service, username, encrypted, self._now()),
            )
            conn.commit()
            return cursor.lastrowid
        finally:
            conn.close()

    def get_entry(self, entry_id: int) -> Optional[dict]:
        conn = self._get_conn()
        try:
            row = conn.execute(
                "SELECT * FROM credentials WHERE id = ?", (entry_id,)
            ).fetchone()
        finally:
            conn.close()

        if row is None:
            return None

        return {
            'id': row['id'],
            'service': row['service'],
            'username': row['username'],
            'password': aes_decrypt(row['encrypted_password'], self._key),
            'created_at': row['created_at'],
        }

    def list_entries(self) -> List[dict]:
        conn = self._get_conn()
        try:
            rows = conn.execute(
                "SELECT id, service, username, created_at FROM credentials ORDER BY created_at DESC"
            ).fetchall()
        finally:
            conn.close()

        return [
            {
                'id': row['id'],
                'service': row['service'],
                'username': row['username'],
                'created_at': row['created_at'],
            }
            for row in rows
        ]

    def search(self, query: str) -> List[dict]:
        conn = self._get_conn()
        try:
            # SECURITY: The % wildcards are part of the PARAMETER, not the SQL string
            rows = conn.execute(
                "SELECT id, service, username, created_at FROM credentials WHERE service LIKE ? ORDER BY service",
                (f"%{query}%",),
            ).fetchall()
        finally:
            conn.close()

        return [
            {
                'id': row['id'],
                'service': row['service'],
                'username': row['username'],
                'created_at': row['created_at'],
            }
            for row in rows
        ]

    def update_entry(self, entry_id: int, service: str = None,
                     username: str = None, password: str = None) -> bool:
        updates = []
        params = []

        if service is not None:
            updates.append("service = ?")
            params.append(service)
        if username is not None:
            updates.append("username = ?")
            params.append(username)
        if password is not None:
            updates.append("encrypted_password = ?")
            params.append(aes_encrypt(password, self._key))

        if not updates:
            return False

        params.append(entry_id)
        sql = f"UPDATE credentials SET {', '.join(updates)} WHERE id = ?"

        conn = self._get_conn()
        try:
            cursor = conn.execute(sql, params)
            conn.commit()
            return cursor.rowcount > 0
        finally:
            conn.close()

    def delete_entry(self, entry_id: int) -> bool:
        """Delete a credential from the vault."""
        conn = self._get_conn()
        try:
            cursor = conn.execute(
                "DELETE FROM credentials WHERE id = ?", (entry_id,)
            )
            conn.commit()
            return cursor.rowcount > 0
        finally:
            conn.close()

    def count(self) -> int:
        """Return the total number of credentials."""
        conn = self._get_conn()
        try:
            row = conn.execute("SELECT COUNT(*) as cnt FROM credentials").fetchone()
            return row['cnt'] if row else 0
        finally:
            conn.close()
