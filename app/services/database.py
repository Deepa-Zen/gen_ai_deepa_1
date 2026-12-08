"""SQLite persistence layer with parameterized queries and thread-safe access."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.config import settings
from app.models.entities import Comment, Message, Post, User, utc_now_iso
from app.security.auth import hash_password
from app.security.crypto import encrypt_direct_message, generate_encrypted_keypair, unlock_private_key


class Database:
    """Encapsulates SQLite storage for users, posts, comments, E2EE messages, webhooks, and audits."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path or settings.db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=30.0)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    department TEXT NOT NULL,
                    role TEXT NOT NULL,
                    title TEXT NOT NULL,
                    bio TEXT NOT NULL DEFAULT '',
                    password_hash TEXT NOT NULL,
                    public_key_b64 TEXT NOT NULL,
                    encrypted_private_key_json TEXT NOT NULL,
                    key_fingerprint TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS posts (
                    id TEXT PRIMARY KEY,
                    author_username TEXT NOT NULL,
                    author_display_name TEXT NOT NULL,
                    department TEXT NOT NULL,
                    category TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    likes_json TEXT NOT NULL DEFAULT '[]',
                    is_pinned INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_posts_created
                    ON posts (is_pinned DESC, created_at DESC);

                CREATE TABLE IF NOT EXISTS comments (
                    id TEXT PRIMARY KEY,
                    post_id TEXT NOT NULL,
                    author_username TEXT NOT NULL,
                    author_display_name TEXT NOT NULL,
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (post_id) REFERENCES posts (id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_comments_post
                    ON comments (post_id, created_at ASC);

                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    sender_username TEXT NOT NULL,
                    recipient_username TEXT NOT NULL,
                    ciphertext_b64 TEXT NOT NULL,
                    nonce_b64 TEXT NOT NULL,
                    sender_fingerprint TEXT NOT NULL,
                    recipient_fingerprint TEXT NOT NULL,
                    key_version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_messages_pair
                    ON messages (sender_username, recipient_username, created_at ASC);

                CREATE TABLE IF NOT EXISTS webhooks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    target_url TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    details TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # --- Users ---

    def create_user(self, user: User) -> User:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO users (
                    id, username, display_name, department, role, title, bio,
                    password_hash, public_key_b64, encrypted_private_key_json,
                    key_fingerprint, is_active, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user.id,
                    user.username,
                    user.display_name,
                    user.department,
                    user.role,
                    user.title,
                    user.bio,
                    user.password_hash,
                    user.public_key_b64,
                    user.encrypted_private_key_json,
                    user.key_fingerprint,
                    1 if user.is_active else 0,
                    user.created_at,
                ),
            )
            self._conn.commit()
        return user

    def get_user_by_username(self, username: str) -> Optional[User]:
        uname = username.strip().lower()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (uname,)
            ).fetchone()
        return User.from_row(row) if row else None

    def list_users(self, department: Optional[str] = None) -> List[User]:
        with self._lock:
            if department and department != "All":
                rows = self._conn.execute(
                    "SELECT * FROM users WHERE department = ? ORDER BY display_name ASC",
                    (department,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM users ORDER BY display_name ASC"
                ).fetchall()
        return [User.from_row(r) for r in rows]

    def update_user_profile(self, user: User) -> User:
        with self._lock:
            self._conn.execute(
                """
                UPDATE users
                SET display_name = ?, department = ?, title = ?, bio = ?
                WHERE username = ?
                """,
                (user.display_name, user.department, user.title, user.bio, user.username),
            )
            self._conn.commit()
        return user

    def count_users(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        return int(row["cnt"])

    # --- Posts & Generator Slices ---

    def create_post(self, post: Post) -> Post:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO posts (
                    id, author_username, author_display_name, department, category,
                    title, body, likes_json, is_pinned, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    post.id,
                    post.author_username,
                    post.author_display_name,
                    post.department,
                    post.category,
                    post.title,
                    post.body,
                    json.dumps(sorted(post.likes)),
                    1 if post.is_pinned else 0,
                    post.created_at,
                ),
            )
            self._conn.commit()
        return post

    def get_post(self, post_id: str) -> Optional[Post]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT p.*, (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
                FROM posts p WHERE p.id = ?
                """,
                (post_id,),
            ).fetchone()
        return Post.from_row(row) if row else None

    def fetch_posts_slice(
        self,
        limit: int,
        offset: int,
        department: Optional[str] = None,
        category: Optional[str] = None,
        query: Optional[str] = None,
    ) -> List[Post]:
        """Fetch a single bounded slice of posts for lazy generator feed loading."""
        clauses: List[str] = []
        params: List[Any] = []
        if department and department != "All":
            clauses.append("p.department = ?")
            params.append(department)
        if category and category != "All":
            clauses.append("p.category = ?")
            params.append(category)
        if query and query.strip():
            like_term = f"%{query.strip()}%"
            clauses.append("(p.title LIKE ? OR p.body LIKE ? OR p.author_display_name LIKE ?)")
            params.extend([like_term, like_term, like_term])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT p.*, (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS comment_count
            FROM posts p
            {where_sql}
            ORDER BY p.is_pinned DESC, p.created_at DESC
            LIMIT ? OFFSET ?
        """
        params.extend([limit, offset])
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [Post.from_row(r) for r in rows]

    def update_post_likes(self, post: Post) -> Post:
        with self._lock:
            self._conn.execute(
                "UPDATE posts SET likes_json = ? WHERE id = ?",
                (json.dumps(sorted(post.likes)), post.id),
            )
            self._conn.commit()
        return post

    def delete_post(self, post_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # --- Comments ---

    def create_comment(self, comment: Comment) -> Comment:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO comments (id, post_id, author_username, author_display_name, body, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    comment.id,
                    comment.post_id,
                    comment.author_username,
                    comment.author_display_name,
                    comment.body,
                    comment.created_at,
                ),
            )
            self._conn.commit()
        return comment

    def fetch_comments_slice(self, post_id: str, limit: int, offset: int) -> List[Comment]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM comments
                WHERE post_id = ?
                ORDER BY created_at ASC
                LIMIT ? OFFSET ?
                """,
                (post_id, limit, offset),
            ).fetchall()
        return [Comment.from_row(r) for r in rows]

    # --- End-to-End Encrypted Direct Messages ---

    def create_message(self, message: Message) -> Message:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO messages (
                    id, sender_username, recipient_username, ciphertext_b64, nonce_b64,
                    sender_fingerprint, recipient_fingerprint, key_version, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message.id,
                    message.sender_username,
                    message.recipient_username,
                    message.ciphertext_b64,
                    message.nonce_b64,
                    message.sender_fingerprint,
                    message.recipient_fingerprint,
                    message.key_version,
                    message.created_at,
                ),
            )
            self._conn.commit()
        return message

    def get_conversation_messages(
        self, user_a: str, user_b: str, limit: int = 100
    ) -> List[Message]:
        ua = user_a.strip().lower()
        ub = user_b.strip().lower()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM messages
                WHERE (sender_username = ? AND recipient_username = ?)
                   OR (sender_username = ? AND recipient_username = ?)
                ORDER BY created_at ASC
                LIMIT ?
                """,
                (ua, ub, ub, ua, limit),
            ).fetchall()
        return [Message.from_row(r) for r in rows]

    # --- Webhooks & Audit ---

    def create_webhook(
        self, name: str, target_url: str, event_type: str, created_by: str
    ) -> Dict[str, Any]:
        wid = str(uuid.uuid4())
        created_at = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO webhooks (id, name, target_url, event_type, is_active, created_by, created_at)
                VALUES (?, ?, ?, ?, 1, ?, ?)
                """,
                (wid, name.strip(), target_url.strip(), event_type.strip(), created_by, created_at),
            )
            self._conn.commit()
        return {
            "id": wid,
            "name": name.strip(),
            "target_url": target_url.strip(),
            "event_type": event_type.strip(),
            "is_active": True,
            "created_by": created_by,
            "created_at": created_at,
        }

    def list_webhooks(self, event_type: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            if event_type:
                rows = self._conn.execute(
                    "SELECT * FROM webhooks WHERE is_active = 1 AND (event_type = ? OR event_type = 'all') ORDER BY created_at DESC",
                    (event_type,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM webhooks ORDER BY created_at DESC"
                ).fetchall()
        return [dict(r) for r in rows]

    def delete_webhook(self, webhook_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def record_audit(self, actor: str, action: str, details: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO audit_logs (id, actor, action, details, created_at) VALUES (?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), actor, action, details, utc_now_iso()),
            )
            self._conn.commit()

    def list_audits(self, limit: int = 30) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def seed_initial_data_if_empty(self) -> None:
        """Populate clean, professional starter accounts and posts when starting on a fresh DB."""
        if self.count_users() > 0:
            return

        admin_pw = "AdminPass123!"
        member_pw = "MemberPass123!"

        admin_keys = generate_encrypted_keypair(admin_pw)
        member_keys = generate_encrypted_keypair(member_pw)

        admin = User(
            username="alice.chen",
            display_name="Alice Chen",
            department="Security",
            role="admin",
            title="Platform Security Lead",
            bio="Managing LAN identity, key verification, and internal communications.",
            password_hash=hash_password(admin_pw),
            public_key_b64=admin_keys.public_key_b64,
            encrypted_private_key_json=admin_keys.encrypted_private_key_json,
            key_fingerprint=admin_keys.key_fingerprint,
        )
        member = User(
            username="marcus.reed",
            display_name="Marcus Reed",
            department="Engineering",
            role="member",
            title="Systems Engineer",
            bio="Building reliable internal services and automation pipelines.",
            password_hash=hash_password(member_pw),
            public_key_b64=member_keys.public_key_b64,
            encrypted_private_key_json=member_keys.encrypted_private_key_json,
            key_fingerprint=member_keys.key_fingerprint,
        )
        self.create_user(admin)
        self.create_user(member)

        p1 = Post(
            author_username=admin.username,
            author_display_name=admin.display_name,
            department="Security",
            category="Announcement",
            title="Welcome to IntraSocial LAN Collaboration Hub",
            body=(
                "IntraSocial is live on our internal network. All direct messages are protected "
                "with client-side X25519 + AES-256-GCM end-to-end encryption. Verify your peer "
                "key fingerprints in the Security & Keys panel before sharing sensitive updates."
            ),
            is_pinned=True,
        )
        p2 = Post(
            author_username=member.username,
            author_display_name=member.display_name,
            department="Engineering",
            category="Engineering",
            title="Generator-Backed Feed & Async API Rollout Complete",
            body=(
                "The internal feed now streams posts in bounded cursor batches via Python "
                "generators while the dashboard aggregates directory, feed, and inbox state "
                "concurrently using asyncio."
            ),
        )
        self.create_post(p1)
        self.create_post(p2)

        self.create_comment(
            Comment(
                post_id=p1.id,
                author_username=member.username,
                author_display_name=member.display_name,
                body="Confirmed E2EE key exchange and mobile browser rendering on the office LAN.",
            )
        )

        # Seed one authentic encrypted direct message between Alice and Marcus
        alice_priv = unlock_private_key(admin.encrypted_private_key_json, admin_pw)
        enc = encrypt_direct_message(
            plaintext="Welcome aboard, Marcus. This channel is end-to-end encrypted.",
            sender_username=admin.username,
            recipient_username=member.username,
            sender_private_key_b64=alice_priv,
            recipient_public_key_b64=member.public_key_b64,
        )
        self.create_message(
            Message(
                sender_username=admin.username,
                recipient_username=member.username,
                ciphertext_b64=enc["ciphertext_b64"],
                nonce_b64=enc["nonce_b64"],
                sender_fingerprint=admin.key_fingerprint,
                recipient_fingerprint=member.key_fingerprint,
            )
        )
        self.record_audit(actor="system", action="seed_database", details="initialized_starter_workspace")


_db_instance: Optional[Database] = None
_db_lock = threading.Lock()


def get_database() -> Database:
    """Return the singleton Database instance."""
    global _db_instance
    with _db_lock:
        if _db_instance is None:
            _db_instance = Database()
            _db_instance.seed_initial_data_if_empty()
        return _db_instance
