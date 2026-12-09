# IntraSocial — LAN-Based Internal Social Media Platform

IntraSocial is a self-hosted internal social network for local area networks (LAN). It provides an authenticated feed, threaded comments, colleague directory, external webhook integrations, and true client-side end-to-end encrypted (E2EE) direct messaging.

## Core Python Architecture

- **Object-Oriented Programming (`app/models/entities.py`)**: `BaseEntity`, `User`, `Post`, `Comment`, and `Message` classes with validation and serialization.
- **Decorators (`app/security/decorators.py`)**: `@require_auth`, `@require_role("admin")`, `@rate_limit`, and `@audit_log`.
- **Generators (`app/services/feed_generator.py`)**: `stream_feed_batches`, `iter_posts`, `filter_posts_by_author`, and `stream_comments` for memory-efficient lazy pagination.
- **Async I/O (`app/services/async_client.py`)**: `AsyncIntraSocialClient` using `asyncio.gather()` + `httpx.AsyncClient`, plus concurrent HMAC-signed webhook dispatching.
- **REST API (`app/api/server.py`)**: FastAPI service listening on `0.0.0.0:8000` with OpenAPI docs at `/docs`.
- **End-to-End Encryption (`app/security/crypto.py`)**: X25519 ECDH key exchange, HKDF-SHA256 per-message key derivation, AES-256-GCM encryption, and PBKDF2-SHA256 + AES-256-GCM password-wrapped private key vaults.
- **Web Interface (`app/ui/streamlit_app.py`)**: Responsive, mobile-friendly, emoji-free Streamlit interface listening on `0.0.0.0:8501`.

## Running the Project

From `e:\AI_PROJECT\hbdim\intrasocial`:

```powershell
.\.venv\Scripts\python.exe run.py
```

Or run tests:

```powershell
.\.venv\Scripts\pytest.exe -v
```

Once running, open `http://localhost:8501` locally or `http://<YOUR_LAN_IP>:8501` from any desktop or mobile browser on the same Wi-Fi/LAN.

## Starter Accounts

- **Admin**: `alice.chen` / `AdminPass123!`
- **Member**: `marcus.reed` / `MemberPass123!`

## Deploy on Render

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https%3A%2F%2Fgithub.com%2FDeepa-Zen%2Fgen_ai_deepa_1)

This repository includes a Render Blueprint in `render.yaml`. In Render, create a new Blueprint and select this repository. Render installs `requirements.txt` and runs `python run.py`; the UI binds to Render's assigned `PORT`, while the REST API remains available locally to the UI on port 8000.

The free demo service uses an ephemeral SQLite directory. Seed users and posts are created automatically on first start, and data can reset after a restart or redeploy. The Blueprint generates fresh signing and inbound API secrets for the service.

