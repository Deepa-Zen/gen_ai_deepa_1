"""Application configuration, secret key persistence, and LAN IP detection."""

from __future__ import annotations

import os
import secrets
import socket
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("INTRASOCIAL_DATA_DIR", BASE_DIR / "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR = Path(os.environ.get("INTRASOCIAL_UPLOAD_DIR", DATA_DIR / "uploads"))
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
MAX_IMAGE_BYTES = 5 * 1024 * 1024


def _load_or_create_secret(secret_path: Path) -> str:
    """Load an existing signing secret or generate and persist a cryptographically random one."""
    env_secret = os.environ.get("INTRASOCIAL_SECRET_KEY")
    if env_secret:
        return env_secret
    if secret_path.exists():
        return secret_path.read_text(encoding="utf-8").strip()
    token = secrets.token_hex(32)
    secret_path.write_text(token, encoding="utf-8")
    return token


def _load_or_create_webhook_key(key_path: Path) -> str:
    """Load or create the inbound integration API key."""
    env_key = os.environ.get("INTRASOCIAL_INBOUND_API_KEY")
    if env_key:
        return env_key
    if key_path.exists():
        return key_path.read_text(encoding="utf-8").strip()
    key = f"is_in_{secrets.token_urlsafe(24)}"
    key_path.write_text(key, encoding="utf-8")
    return key


def detect_lan_ip() -> str:
    """Detect the primary LAN IPv4 address for multi-device access on the local network."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
    except OSError:
        ip = "127.0.0.1"
    finally:
        sock.close()
    return ip


@dataclass(frozen=True)
class Settings:
    """Central runtime configuration for IntraSocial."""

    app_name: str = "IntraSocial"
    host: str = os.environ.get("INTRASOCIAL_HOST", "0.0.0.0")
    api_port: int = int(os.environ.get("INTRASOCIAL_API_PORT", "8000"))
    ui_port: int = int(os.environ.get("PORT", os.environ.get("INTRASOCIAL_UI_PORT", "8501")))
    db_path: Path = Path(os.environ.get("INTRASOCIAL_DB_PATH", DATA_DIR / "intrasocial.db"))
    secret_key: str = _load_or_create_secret(DATA_DIR / ".jwt_secret")
    inbound_api_key: str = _load_or_create_webhook_key(DATA_DIR / ".inbound_api_key")
    token_ttl_seconds: int = int(os.environ.get("INTRASOCIAL_TOKEN_TTL", "28800"))
    default_feed_batch_size: int = 10

    @property
    def api_base_url(self) -> str:
        return os.environ.get("INTRASOCIAL_API_URL", f"http://127.0.0.1:{self.api_port}")

    @property
    def lan_ip(self) -> str:
        return detect_lan_ip()


settings = Settings()
