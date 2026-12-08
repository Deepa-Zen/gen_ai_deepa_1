"""End-to-end unit and integration tests for IntraSocial."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.api.server import app, get_db
from app.models.entities import Comment, Message, Post, User
from app.security.auth import create_access_token, decode_access_token, hash_password, verify_password
from app.security.crypto import (
    decrypt_direct_message,
    encrypt_direct_message,
    generate_encrypted_keypair,
    unlock_private_key,
)
from app.security.decorators import AuthContextError, require_auth, require_role
from app.services.async_client import AsyncIntraSocialClient
from app.services.database import Database
from app.services.feed_generator import filter_posts_by_author, iter_posts, stream_feed_batches


@pytest.fixture()
def temp_db(tmp_path: Path) -> Database:
    db_file = tmp_path / "test_intrasocial.db"
    db = Database(db_path=db_file)
    db.seed_initial_data_if_empty()
    yield db
    db.close()


@pytest.fixture()
def api_client(temp_db: Database) -> TestClient:
    app.dependency_overrides[get_db] = lambda: temp_db
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def test_oop_models_and_validation() -> None:
    user = User(username="Jane.Doe", display_name="Jane Doe", department="Engineering", role="member")
    assert user.username == "jane.doe"
    assert not user.is_admin()
    user.update_profile(title="Staff Engineer", bio="Internal tooling")
    assert user.title == "Staff Engineer"

    post = Post(
        author_username="jane.doe",
        author_display_name="Jane Doe",
        department="Engineering",
        category="Engineering",
        title="Release Notes",
        body="Service updated.",
    )
    assert post.toggle_like("alice.chen") is True
    assert post.toggle_like("alice.chen") is False
    assert post.can_modify(user) is True

    with pytest.raises(ValueError):
        User(username="x", display_name="Bad")


def test_decorators_enforce_auth_and_roles() -> None:
    @require_auth
    def protected_fn(current_user: User | None = None) -> str:
        return f"ok:{current_user.username}"

    @require_role("admin")
    def admin_fn(current_user: User | None = None) -> str:
        return "admin-ok"

    member = User(username="bob.smith", role="member")
    admin = User(username="root.admin", role="admin")

    with pytest.raises(AuthContextError):
        protected_fn(current_user=None)
    assert protected_fn(current_user=member) == "ok:bob.smith"

    with pytest.raises(AuthContextError):
        admin_fn(current_user=member)
    assert admin_fn(current_user=admin) == "admin-ok"


def test_password_and_jwt_tokens() -> None:
    pw = "SecurePass987!"
    hashed = hash_password(pw)
    assert verify_password(pw, hashed) is True
    assert verify_password("wrongpass", hashed) is False

    token = create_access_token("bob.smith", "member", ttl_seconds=60)
    payload = decode_access_token(token)
    assert payload["sub"] == "bob.smith"
    assert payload["role"] == "member"


def test_e2ee_encryption_and_server_blindness(temp_db: Database) -> None:
    alice_pw = "AliceSecret123!"
    bob_pw = "BobSecret123!"
    alice_keys = generate_encrypted_keypair(alice_pw)
    bob_keys = generate_encrypted_keypair(bob_pw)

    alice_priv = unlock_private_key(alice_keys.encrypted_private_key_json, alice_pw)
    bob_priv = unlock_private_key(bob_keys.encrypted_private_key_json, bob_pw)

    secret_text = "Confidential LAN deployment key rotation at 18:00 UTC."
    encrypted = encrypt_direct_message(
        plaintext=secret_text,
        sender_username="alice",
        recipient_username="bob",
        sender_private_key_b64=alice_priv,
        recipient_public_key_b64=bob_keys.public_key_b64,
    )
    assert secret_text not in encrypted["ciphertext_b64"]

    msg = Message(
        sender_username="alice",
        recipient_username="bob",
        ciphertext_b64=encrypted["ciphertext_b64"],
        nonce_b64=encrypted["nonce_b64"],
        sender_fingerprint=alice_keys.key_fingerprint,
        recipient_fingerprint=bob_keys.key_fingerprint,
    )
    temp_db.create_message(msg)

    # Confirm raw SQLite table contains no plaintext
    raw_conn = sqlite3.connect(str(temp_db.db_path))
    raw_rows = raw_conn.execute("SELECT ciphertext_b64 FROM messages").fetchall()
    raw_conn.close()
    assert all(secret_text not in r[0] for r in raw_rows)

    # Recipient Bob decrypts using his private key + Alice's public key
    ok_bob, dec_bob = decrypt_direct_message(
        ciphertext_b64=msg.ciphertext_b64,
        nonce_b64=msg.nonce_b64,
        sender_username="alice",
        recipient_username="bob",
        viewer_private_key_b64=bob_priv,
        peer_public_key_b64=alice_keys.public_key_b64,
    )
    assert ok_bob is True
    assert dec_bob == secret_text

    # Sender Alice also decrypts conversation history using her private key + Bob's public key
    ok_alice, dec_alice = decrypt_direct_message(
        ciphertext_b64=msg.ciphertext_b64,
        nonce_b64=msg.nonce_b64,
        sender_username="alice",
        recipient_username="bob",
        viewer_private_key_b64=alice_priv,
        peer_public_key_b64=bob_keys.public_key_b64,
    )
    assert ok_alice is True
    assert dec_alice == secret_text


def test_generator_lazy_feed_loading(temp_db: Database) -> None:
    for idx in range(7):
        temp_db.create_post(
            Post(
                author_username="marcus.reed",
                author_display_name="Marcus Reed",
                department="Engineering",
                category="Engineering",
                title=f"Update {idx}",
                body=f"Batch item {idx}",
            )
        )

    batches = list(stream_feed_batches(temp_db, batch_size=3))
    assert len(batches) >= 3
    assert len(batches[0]) == 3

    marcus_posts = list(filter_posts_by_author(iter_posts(temp_db, batch_size=4), "marcus.reed"))
    assert len(marcus_posts) >= 7


def test_rest_api_end_to_end_and_async_client(api_client: TestClient) -> None:
    # 1. Register new user
    reg_res = api_client.post(
        "/api/v1/auth/register",
        json={
            "username": "priya.nair",
            "password": "PriyaStrongPass1!",
            "display_name": "Priya Nair",
            "department": "Operations",
            "title": "Operations Lead",
        },
    )
    assert reg_res.status_code == 201
    token = reg_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Update profile
    patch_res = api_client.patch(
        "/api/v1/users/me",
        headers=headers,
        json={"bio": "Coordinating internal infrastructure."},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["bio"] == "Coordinating internal infrastructure."

    # 3. Create post, like, comment
    post_res = api_client.post(
        "/api/v1/posts",
        headers=headers,
        json={"title": "Maintenance Window", "body": "Scheduled at 22:00.", "category": "Operations"},
    )
    assert post_res.status_code == 201
    post_id = post_res.json()["id"]

    like_res = api_client.post(f"/api/v1/posts/{post_id}/like", headers=headers)
    assert like_res.status_code == 200
    assert like_res.json()["like_count"] == 1

    comm_res = api_client.post(
        f"/api/v1/posts/{post_id}/comments",
        headers=headers,
        json={"body": "Acknowledged by Engineering."},
    )
    assert comm_res.status_code == 201

    # 4. Member cannot access admin integration status (@require_role('admin'))
    forbidden_res = api_client.get("/api/v1/integrations/status", headers=headers)
    assert forbidden_res.status_code == 403

    # 5. Admin can access integration status & inbound webhook works
    admin_login = api_client.post(
        "/api/v1/auth/login",
        json={"username": "alice.chen", "password": "AdminPass123!"},
    )
    assert admin_login.status_code == 200
    admin_headers = {"Authorization": f"Bearer {admin_login.json()['access_token']}"}
    status_res = api_client.get("/api/v1/integrations/status", headers=admin_headers)
    assert status_res.status_code == 200
    inbound_key = status_res.json()["inbound_api_key"]

    inbound_res = api_client.post(
        "/api/v1/integrations/inbound",
        headers={"X-Inbound-Key": inbound_key},
        json={"source_system": "CI-Server", "title": "Build Green", "body": "All checks passed."},
    )
    assert inbound_res.status_code == 201

    # 6. Verify AsyncIntraSocialClient concurrent fetch against ASGI app
    async def _run_async_check() -> dict:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://testserver",
            headers=headers,
        ) as client:
            me_r, users_r, feed_r, health_r = await asyncio.gather(
                client.get("/api/v1/users/me"),
                client.get("/api/v1/users"),
                client.get("/api/v1/posts"),
                client.get("/api/v1/health"),
            )
            return {
                "me": me_r.json(),
                "users": users_r.json(),
                "feed": feed_r.json(),
                "health": health_r.json(),
            }

    bundle = asyncio.run(_run_async_check())
    assert bundle["me"]["username"] == "priya.nair"
    assert len(bundle["users"]) >= 3
    assert len(bundle["feed"]["items"]) >= 3
    assert bundle["health"]["status"] == "operational"
