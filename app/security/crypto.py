"""End-to-End Encryption (E2EE) primitives using X25519 ECDH, HKDF-SHA256, and AES-256-GCM."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from typing import Dict, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

KEY_WRAP_ITERATIONS = 310_000


def compute_key_fingerprint(public_key_b64: str) -> str:
    """Return a short SHA-256 hex fingerprint for key verification in the UI."""
    raw = base64.b64decode(public_key_b64)
    digest = hashlib.sha256(raw).hexdigest().upper()
    return ":".join(digest[i : i + 4] for i in range(0, 16, 4))


def _derive_vault_key(password: str, salt: bytes) -> bytes:
    """Derive a 256-bit AES key from the user's password to wrap their X25519 private key."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KEY_WRAP_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


@dataclass(frozen=True)
class KeyPairBundle:
    """Holds a user's public key, password-encrypted private key vault, and fingerprint."""

    public_key_b64: str
    encrypted_private_key_json: str
    key_fingerprint: str


def generate_encrypted_keypair(password: str) -> KeyPairBundle:
    """Generate an X25519 keypair and encrypt the private key with a password-derived AES-256-GCM key."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters to protect E2EE keys.")

    private_key = X25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    salt = os.urandom(16)
    nonce = os.urandom(12)
    wrap_key = _derive_vault_key(password, salt)
    wrapped = AESGCM(wrap_key).encrypt(nonce, private_bytes, b"intrasocial-key-vault-v1")

    vault_payload = {
        "v": 1,
        "alg": "PBKDF2-SHA256+AES-256-GCM",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(wrapped).decode("ascii"),
    }
    public_b64 = base64.b64encode(public_bytes).decode("ascii")
    return KeyPairBundle(
        public_key_b64=public_b64,
        encrypted_private_key_json=json.dumps(vault_payload, separators=(",", ":")),
        key_fingerprint=compute_key_fingerprint(public_b64),
    )


def unlock_private_key(encrypted_private_key_json: str, password: str) -> str:
    """Decrypt the user's X25519 private key vault locally using their password; returns base64 raw key."""
    vault = json.loads(encrypted_private_key_json)
    salt = base64.b64decode(vault["salt"])
    nonce = base64.b64decode(vault["nonce"])
    ct = base64.b64decode(vault["ct"])
    wrap_key = _derive_vault_key(password, salt)
    private_bytes = AESGCM(wrap_key).decrypt(nonce, ct, b"intrasocial-key-vault-v1")
    return base64.b64encode(private_bytes).decode("ascii")


def _derive_conversation_key(
    my_private_key_b64: str,
    peer_public_key_b64: str,
    user_a: str,
    user_b: str,
    nonce: bytes,
) -> bytes:
    """Derive a per-message symmetric AES-256 key via X25519 ECDH + HKDF-SHA256."""
    priv = X25519PrivateKey.from_private_bytes(base64.b64decode(my_private_key_b64))
    pub = X25519PublicKey.from_public_bytes(base64.b64decode(peer_public_key_b64))
    shared_secret = priv.exchange(pub)

    participants = "|".join(sorted([user_a.strip().lower(), user_b.strip().lower()]))
    info = f"intrasocial-e2ee-v1:{participants}".encode("utf-8")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=nonce,
        info=info,
    )
    return hkdf.derive(shared_secret)


def encrypt_direct_message(
    plaintext: str,
    sender_username: str,
    recipient_username: str,
    sender_private_key_b64: str,
    recipient_public_key_b64: str,
) -> Dict[str, str]:
    """Encrypt a direct message on the sender client before transmission to the REST API."""
    text = plaintext.strip()
    if not text:
        raise ValueError("Cannot encrypt an empty message.")
    nonce = os.urandom(12)
    sym_key = _derive_conversation_key(
        sender_private_key_b64,
        recipient_public_key_b64,
        sender_username,
        recipient_username,
        nonce,
    )
    aad = f"{sender_username.lower()}->{recipient_username.lower()}".encode("utf-8")
    ciphertext = AESGCM(sym_key).encrypt(nonce, text.encode("utf-8"), aad)
    return {
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "nonce_b64": base64.b64encode(nonce).decode("ascii"),
    }


def decrypt_direct_message(
    ciphertext_b64: str,
    nonce_b64: str,
    sender_username: str,
    recipient_username: str,
    viewer_private_key_b64: str,
    peer_public_key_b64: str,
) -> Tuple[bool, str]:
    """Decrypt a direct message locally using the viewer's private key and peer's public key."""
    try:
        nonce = base64.b64decode(nonce_b64)
        ciphertext = base64.b64decode(ciphertext_b64)
        sym_key = _derive_conversation_key(
            viewer_private_key_b64,
            peer_public_key_b64,
            sender_username,
            recipient_username,
            nonce,
        )
        aad = f"{sender_username.lower()}->{recipient_username.lower()}".encode("utf-8")
        plaintext_bytes = AESGCM(sym_key).decrypt(nonce, ciphertext, aad)
        return True, plaintext_bytes.decode("utf-8")
    except Exception:
        return False, "[Unable to decrypt message with current session key]"
