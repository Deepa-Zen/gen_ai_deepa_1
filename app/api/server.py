"""FastAPI REST API for IntraSocial: Auth, Profiles, Posts, Comments, E2EE Messaging, and Integrations."""

from __future__ import annotations

import hmac
from contextlib import asynccontextmanager
from itertools import islice
from typing import Any, AsyncGenerator, Dict, List, Optional

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.config import settings
from app.models.entities import Comment, Message, Post, User
from app.security.auth import create_access_token, decode_access_token, hash_password, verify_password
from app.security.crypto import compute_key_fingerprint, generate_encrypted_keypair
from app.security.decorators import audit_log, rate_limit, require_auth, require_role
from app.services.async_client import dispatch_webhook_events
from app.services.database import Database, get_database
from app.services.feed_generator import stream_comments, stream_feed_batches

@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Initialize SQLite schema and starter data eagerly on server startup."""
    get_database()
    yield


app = FastAPI(
    title="IntraSocial LAN REST API",
    version="1.0.0",
    description="Internal LAN social media REST API with E2EE direct messaging and role-based access control.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

bearer_scheme = HTTPBearer(auto_error=False)


# --- Pydantic Schemas ---


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: str = Field(..., min_length=1, max_length=64)
    department: str = Field(default="General", min_length=1, max_length=48)
    title: str = Field(default="Team Member", min_length=1, max_length=64)
    bio: str = Field(default="", max_length=280)
    public_key_b64: Optional[str] = None
    encrypted_private_key_json: Optional[str] = None


class LoginRequest(BaseModel):
    username: str
    password: str


class ProfileUpdateRequest(BaseModel):
    display_name: Optional[str] = Field(default=None, min_length=1, max_length=64)
    department: Optional[str] = Field(default=None, min_length=1, max_length=48)
    title: Optional[str] = Field(default=None, min_length=1, max_length=64)
    bio: Optional[str] = Field(default=None, max_length=280)


class CreatePostRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=140)
    body: str = Field(..., min_length=1, max_length=4000)
    category: str = Field(default="General")
    is_pinned: bool = False


class CreateCommentRequest(BaseModel):
    body: str = Field(..., min_length=1, max_length=1500)


class SendMessageRequest(BaseModel):
    recipient_username: str
    ciphertext_b64: str
    nonce_b64: str
    key_version: int = 1


class WebhookCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    target_url: str = Field(..., min_length=7, max_length=256)
    event_type: str = Field(default="post.created")


class InboundIntegrationRequest(BaseModel):
    source_system: str = Field(..., min_length=1, max_length=64)
    title: str = Field(..., min_length=1, max_length=140)
    body: str = Field(..., min_length=1, max_length=4000)
    department: str = Field(default="Operations")
    category: str = Field(default="Announcement")


# --- Auth Dependency ---


def get_db() -> Database:
    return get_database()


def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    db: Database = Depends(get_db),
) -> User:
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer authentication token.",
        )
    try:
        payload = decode_access_token(credentials.credentials)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
        ) from exc

    user = db.get_user_by_username(payload.get("sub", ""))
    if not user or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authenticated user account is unavailable or inactive.",
        )
    return user


# --- Health & Metadata ---


@app.get("/api/v1/health")
async def health_check() -> Dict[str, Any]:
    return {
        "status": "operational",
        "service": settings.app_name,
        "lan_ip": settings.lan_ip,
        "api_port": settings.api_port,
        "ui_port": settings.ui_port,
        "e2ee_protocol": "X25519+HKDF-SHA256+AES-256-GCM",
    }


# --- Authentication ---


@app.post("/api/v1/auth/register", status_code=status.HTTP_201_CREATED)
@rate_limit(max_calls=20, window_seconds=60, key_prefix="register")
@audit_log("user_register")
async def register_user(req: RegisterRequest, db: Database = Depends(get_db)) -> Dict[str, Any]:
    existing = db.get_user_by_username(req.username)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already registered.",
        )

    if req.public_key_b64 and req.encrypted_private_key_json:
        pub_b64 = req.public_key_b64
        enc_priv = req.encrypted_private_key_json
        fingerprint = compute_key_fingerprint(pub_b64)
    else:
        bundle = generate_encrypted_keypair(req.password)
        pub_b64 = bundle.public_key_b64
        enc_priv = bundle.encrypted_private_key_json
        fingerprint = bundle.key_fingerprint

    role = "admin" if db.count_users() == 0 else "member"
    try:
        user = User(
            username=req.username,
            display_name=req.display_name,
            department=req.department,
            role=role,
            title=req.title,
            bio=req.bio,
            password_hash=hash_password(req.password),
            public_key_b64=pub_b64,
            encrypted_private_key_json=enc_priv,
            key_fingerprint=fingerprint,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    db.create_user(user)
    token = create_access_token(username=user.username, role=user.role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user.to_dict(),
    }


@app.post("/api/v1/auth/login")
@rate_limit(max_calls=30, window_seconds=60, key_prefix="login")
@audit_log("user_login")
async def login_user(req: LoginRequest, db: Database = Depends(get_db)) -> Dict[str, Any]:
    user = db.get_user_by_username(req.username)
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated.",
        )
    token = create_access_token(username=user.username, role=user.role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": user.to_dict(),
    }


# --- User Profiles & Directory ---


@app.get("/api/v1/users/me")
@require_auth
async def get_my_profile(current_user: User = Depends(get_current_user)) -> Dict[str, Any]:
    return current_user.to_dict()


@app.patch("/api/v1/users/me")
@require_auth
@audit_log("profile_update")
async def update_my_profile(
    req: ProfileUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    try:
        current_user.update_profile(
            display_name=req.display_name,
            department=req.department,
            title=req.title,
            bio=req.bio,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    db.update_user_profile(current_user)
    return current_user.to_dict()


@app.get("/api/v1/users")
@require_auth
async def list_directory(
    department: Optional[str] = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> List[Dict[str, Any]]:
    _ = current_user
    return [u.to_public_dict() for u in db.list_users(department=department)]


@app.get("/api/v1/users/{username}/public-key")
@require_auth
async def get_user_public_key(
    username: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    _ = current_user
    target = db.get_user_by_username(username)
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return {
        "username": target.username,
        "display_name": target.display_name,
        "public_key_b64": target.public_key_b64,
        "key_fingerprint": target.key_fingerprint,
    }


# --- Feed Posts & Comments (Generator-Backed) ---


@app.get("/api/v1/posts")
@require_auth
async def get_feed(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=10, ge=1, le=50),
    department: Optional[str] = Query(default="All"),
    category: Optional[str] = Query(default="All"),
    query: Optional[str] = Query(default=""),
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    _ = current_user
    batch_gen = stream_feed_batches(
        db=db,
        batch_size=limit + 1,
        start_offset=offset,
        department=department,
        category=category,
        query=query,
    )
    first_chunk = next(batch_gen, [])
    has_more = len(first_chunk) > limit
    items = [post.to_dict() for post in first_chunk[:limit]]
    return {
        "items": items,
        "offset": offset,
        "limit": limit,
        "next_offset": offset + len(items),
        "has_more": has_more,
    }


@app.post("/api/v1/posts", status_code=status.HTTP_201_CREATED)
@require_auth
@rate_limit(max_calls=20, window_seconds=60, key_prefix="create_post")
@audit_log("create_post")
async def create_post(
    req: CreatePostRequest,
    background_tasks: BackgroundTasks,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    pinned = req.is_pinned and current_user.is_admin()
    try:
        post = Post(
            author_username=current_user.username,
            author_display_name=current_user.display_name,
            department=current_user.department,
            category=req.category,
            title=req.title,
            body=req.body,
            is_pinned=pinned,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    db.create_post(post)
    hooks = db.list_webhooks(event_type="post.created")
    if hooks:
        background_tasks.add_task(
            dispatch_webhook_events,
            hooks,
            "post.created",
            post.to_dict(),
            settings.secret_key,
        )
    return post.to_dict()


@app.post("/api/v1/posts/{post_id}/like")
@require_auth
async def toggle_post_like(
    post_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    post = db.get_post(post_id)
    if not post:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    liked = post.toggle_like(current_user.username)
    db.update_post_likes(post)
    return {"post_id": post.id, "liked": liked, "like_count": len(post.likes)}


@app.delete("/api/v1/posts/{post_id}")
@require_auth
@audit_log("delete_post")
async def delete_post(
    post_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    post = db.get_post(post_id)
    if not post:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    if not post.can_modify(current_user):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the author or an administrator can delete this post.",
        )
    db.delete_post(post_id)
    return {"deleted": True, "post_id": post_id}


@app.get("/api/v1/posts/{post_id}/comments")
@require_auth
async def get_post_comments(
    post_id: str,
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> List[Dict[str, Any]]:
    _ = current_user
    if not db.get_post(post_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    comments_gen = stream_comments(db=db, post_id=post_id, batch_size=25)
    return [c.to_dict() for c in islice(comments_gen, limit)]


@app.post("/api/v1/posts/{post_id}/comments", status_code=status.HTTP_201_CREATED)
@require_auth
@rate_limit(max_calls=30, window_seconds=60, key_prefix="create_comment")
async def add_comment(
    post_id: str,
    req: CreateCommentRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    if not db.get_post(post_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Post not found.")
    try:
        comment = Comment(
            post_id=post_id,
            author_username=current_user.username,
            author_display_name=current_user.display_name,
            body=req.body,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
    db.create_comment(comment)
    return comment.to_dict()


# --- End-to-End Encrypted Direct Messages ---


@app.get("/api/v1/messages/{peer_username}")
@require_auth
async def get_encrypted_thread(
    peer_username: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> List[Dict[str, Any]]:
    peer = db.get_user_by_username(peer_username)
    if not peer:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")
    msgs = db.get_conversation_messages(current_user.username, peer.username)
    return [m.to_dict() for m in msgs]


@app.post("/api/v1/messages", status_code=status.HTTP_201_CREATED)
@require_auth
@rate_limit(max_calls=60, window_seconds=60, key_prefix="send_message")
async def relay_encrypted_message(
    req: SendMessageRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    peer = db.get_user_by_username(req.recipient_username)
    if not peer:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient not found.")
    if peer.username == current_user.username:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Cannot send direct messages to yourself.",
        )

    msg = Message(
        sender_username=current_user.username,
        recipient_username=peer.username,
        ciphertext_b64=req.ciphertext_b64,
        nonce_b64=req.nonce_b64,
        sender_fingerprint=current_user.key_fingerprint,
        recipient_fingerprint=peer.key_fingerprint,
        key_version=req.key_version,
    )
    db.create_message(msg)
    return msg.to_dict()


# --- External Integrations & Admin Controls ---


@app.get("/api/v1/integrations/status")
@require_auth
@require_role("admin")
async def get_integrations_status(
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    _ = current_user
    return {
        "inbound_api_key": settings.inbound_api_key,
        "webhooks": db.list_webhooks(),
        "audit_logs": db.list_audits(limit=25),
    }


@app.post("/api/v1/integrations/webhooks", status_code=status.HTTP_201_CREATED)
@require_auth
@require_role("admin")
@audit_log("register_webhook")
async def register_webhook(
    req: WebhookCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    if not (req.target_url.startswith("http://") or req.target_url.startswith("https://")):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Webhook target_url must start with http:// or https://",
        )
    return db.create_webhook(
        name=req.name,
        target_url=req.target_url,
        event_type=req.event_type,
        created_by=current_user.username,
    )


@app.delete("/api/v1/integrations/webhooks/{webhook_id}")
@require_auth
@require_role("admin")
@audit_log("delete_webhook")
async def remove_webhook(
    webhook_id: str,
    current_user: User = Depends(get_current_user),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    _ = current_user
    if not db.delete_webhook(webhook_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found.")
    return {"deleted": True, "webhook_id": webhook_id}


@app.post("/api/v1/integrations/inbound", status_code=status.HTTP_201_CREATED)
@audit_log("inbound_integration_post")
async def inbound_integration_post(
    req: InboundIntegrationRequest,
    x_inbound_key: Optional[str] = Header(default=None, alias="X-Inbound-Key"),
    db: Database = Depends(get_db),
) -> Dict[str, Any]:
    """Allow external LAN services (CI/CD, monitoring, alerts) to publish verified feed updates."""
    if not x_inbound_key or not hmac.compare_digest(x_inbound_key, settings.inbound_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-Inbound-Key header.",
        )
    post = Post(
        author_username="integration-bot",
        author_display_name=f"Integration: {req.source_system}",
        department=req.department,
        category=req.category,
        title=req.title,
        body=req.body,
        is_pinned=False,
    )
    db.create_post(post)
    return post.to_dict()
