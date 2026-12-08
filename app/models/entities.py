"""Object-oriented domain entities for IntraSocial: User, Post, Comment, and Message."""

from __future__ import annotations

import json
import re
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set

USERNAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")
VALID_ROLES = {"member", "admin"}
VALID_CATEGORIES = {"General", "Engineering", "Operations", "Announcement", "Security"}


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class BaseEntity(ABC):
    """Abstract base class providing identity, timestamps, and serialization contracts."""

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=utc_now_iso)

    @abstractmethod
    def to_dict(self) -> Dict[str, Any]:
        """Serialize the entity to a JSON-safe dictionary."""

    @classmethod
    @abstractmethod
    def from_row(cls, row: Any) -> "BaseEntity":
        """Reconstruct an entity from a SQLite row or mapping."""


@dataclass
class User(BaseEntity):
    """Represents an internal organization member with cryptographic E2EE key metadata."""

    username: str = ""
    display_name: str = ""
    department: str = "General"
    role: str = "member"
    title: str = "Team Member"
    bio: str = ""
    password_hash: str = ""
    public_key_b64: str = ""
    encrypted_private_key_json: str = ""
    key_fingerprint: str = ""
    is_active: bool = True

    def __post_init__(self) -> None:
        self.username = self.username.strip().lower()
        if not USERNAME_PATTERN.match(self.username):
            raise ValueError(
                "Username must be 3-32 characters using letters, numbers, '.', '-', or '_'."
            )
        if self.role not in VALID_ROLES:
            raise ValueError(f"Invalid role '{self.role}'. Must be one of {sorted(VALID_ROLES)}.")
        self.display_name = (self.display_name or self.username).strip()
        self.department = (self.department or "General").strip()
        self.title = (self.title or "Team Member").strip()

    def is_admin(self) -> bool:
        """Return True if the user holds administrative privileges."""
        return self.role == "admin"

    def update_profile(
        self,
        display_name: Optional[str] = None,
        department: Optional[str] = None,
        title: Optional[str] = None,
        bio: Optional[str] = None,
    ) -> None:
        """Update editable profile attributes with validation."""
        if display_name is not None:
            cleaned = display_name.strip()
            if not cleaned or len(cleaned) > 64:
                raise ValueError("Display name must be between 1 and 64 characters.")
            self.display_name = cleaned
        if department is not None:
            cleaned_dept = department.strip()
            if not cleaned_dept or len(cleaned_dept) > 48:
                raise ValueError("Department must be between 1 and 48 characters.")
            self.department = cleaned_dept
        if title is not None:
            self.title = title.strip()[:64] or "Team Member"
        if bio is not None:
            self.bio = bio.strip()[:280]

    def to_public_dict(self) -> Dict[str, Any]:
        """Return a safe public representation excluding password hashes and private vaults."""
        return {
            "id": self.id,
            "username": self.username,
            "display_name": self.display_name,
            "department": self.department,
            "role": self.role,
            "title": self.title,
            "bio": self.bio,
            "public_key_b64": self.public_key_b64,
            "key_fingerprint": self.key_fingerprint,
            "is_active": self.is_active,
            "created_at": self.created_at,
        }

    def to_dict(self) -> Dict[str, Any]:
        data = self.to_public_dict()
        data["encrypted_private_key_json"] = self.encrypted_private_key_json
        return data

    @classmethod
    def from_row(cls, row: Any) -> "User":
        return cls(
            id=row["id"],
            username=row["username"],
            display_name=row["display_name"],
            department=row["department"],
            role=row["role"],
            title=row["title"],
            bio=row["bio"],
            password_hash=row["password_hash"],
            public_key_b64=row["public_key_b64"],
            encrypted_private_key_json=row["encrypted_private_key_json"],
            key_fingerprint=row["key_fingerprint"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
        )


@dataclass
class Post(BaseEntity):
    """Represents an internal feed post published by a user or integration."""

    author_username: str = ""
    author_display_name: str = ""
    department: str = "General"
    category: str = "General"
    title: str = ""
    body: str = ""
    image_url: str = ""
    likes: Set[str] = field(default_factory=set)
    comment_count: int = 0
    is_pinned: bool = False

    def __post_init__(self) -> None:
        self.author_username = self.author_username.strip().lower()
        self.title = self.title.strip()
        self.body = self.body.strip()
        if not self.title or len(self.title) > 140:
            raise ValueError("Post title must be between 1 and 140 characters.")
        if not self.body or len(self.body) > 4000:
            raise ValueError("Post body must be between 1 and 4000 characters.")
        if self.category not in VALID_CATEGORIES:
            self.category = "General"

    def toggle_like(self, username: str) -> bool:
        """Toggle a user's like on this post; returns True if liked after toggle."""
        uname = username.strip().lower()
        if uname in self.likes:
            self.likes.remove(uname)
            return False
        self.likes.add(uname)
        return True

    def can_modify(self, user: User) -> bool:
        """Return True if the given user owns the post or is an admin."""
        return user.is_admin() or user.username == self.author_username

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name or self.author_username,
            "department": self.department,
            "category": self.category,
            "title": self.title,
            "body": self.body,
            "image_url": self.image_url,
            "likes": sorted(self.likes),
            "like_count": len(self.likes),
            "comment_count": self.comment_count,
            "is_pinned": self.is_pinned,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Any) -> "Post":
        raw_likes = row["likes_json"] if "likes_json" in row.keys() else "[]"
        likes_list: List[str] = json.loads(raw_likes or "[]")
        comment_count = row["comment_count"] if "comment_count" in row.keys() else 0
        image_url = row["image_url"] if "image_url" in row.keys() else ""
        return cls(
            id=row["id"],
            author_username=row["author_username"],
            author_display_name=row["author_display_name"],
            department=row["department"],
            category=row["category"],
            title=row["title"],
            body=row["body"],
            image_url=image_url or "",
            likes=set(likes_list),
            comment_count=int(comment_count),
            is_pinned=bool(row["is_pinned"]),
            created_at=row["created_at"],
        )


@dataclass
class Comment(BaseEntity):
    """Represents a threaded reply on an internal Post."""

    post_id: str = ""
    author_username: str = ""
    author_display_name: str = ""
    body: str = ""

    def __post_init__(self) -> None:
        self.author_username = self.author_username.strip().lower()
        self.body = self.body.strip()
        if not self.post_id:
            raise ValueError("Comment must reference a valid post_id.")
        if not self.body or len(self.body) > 1500:
            raise ValueError("Comment body must be between 1 and 1500 characters.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "post_id": self.post_id,
            "author_username": self.author_username,
            "author_display_name": self.author_display_name or self.author_username,
            "body": self.body,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Any) -> "Comment":
        return cls(
            id=row["id"],
            post_id=row["post_id"],
            author_username=row["author_username"],
            author_display_name=row["author_display_name"],
            body=row["body"],
            created_at=row["created_at"],
        )


@dataclass
class Message(BaseEntity):
    """Represents an end-to-end encrypted direct message stored as ciphertext only."""

    sender_username: str = ""
    recipient_username: str = ""
    ciphertext_b64: str = ""
    nonce_b64: str = ""
    sender_fingerprint: str = ""
    recipient_fingerprint: str = ""
    key_version: int = 1

    def __post_init__(self) -> None:
        self.sender_username = self.sender_username.strip().lower()
        self.recipient_username = self.recipient_username.strip().lower()
        if not self.sender_username or not self.recipient_username:
            raise ValueError("Message requires both sender_username and recipient_username.")
        if not self.ciphertext_b64 or not self.nonce_b64:
            raise ValueError("Message must contain encrypted ciphertext_b64 and nonce_b64.")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "sender_username": self.sender_username,
            "recipient_username": self.recipient_username,
            "ciphertext_b64": self.ciphertext_b64,
            "nonce_b64": self.nonce_b64,
            "sender_fingerprint": self.sender_fingerprint,
            "recipient_fingerprint": self.recipient_fingerprint,
            "key_version": self.key_version,
            "created_at": self.created_at,
        }

    @classmethod
    def from_row(cls, row: Any) -> "Message":
        return cls(
            id=row["id"],
            sender_username=row["sender_username"],
            recipient_username=row["recipient_username"],
            ciphertext_b64=row["ciphertext_b64"],
            nonce_b64=row["nonce_b64"],
            sender_fingerprint=row["sender_fingerprint"],
            recipient_fingerprint=row["recipient_fingerprint"],
            key_version=int(row["key_version"]),
            created_at=row["created_at"],
        )
