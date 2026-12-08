"""Async I/O client and webhook dispatcher using asyncio and httpx.AsyncClient."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from typing import Any, Dict, List, Optional

import httpx


class AsyncIntraSocialClient:
    """Concurrent REST API client used by the UI and integration workers."""

    def __init__(self, base_url: str, token: Optional[str] = None, timeout: float = 20.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _headers(self) -> Dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def fetch_dashboard_bundle(
        self,
        department: str = "All",
        category: str = "All",
        query: str = "",
        offset: int = 0,
        limit: int = 10,
    ) -> Dict[str, Any]:
        """Concurrently fetch user profile, directory, feed page, and health status."""
        async with httpx.AsyncClient(
            base_url=self.base_url, headers=self._headers(), timeout=self.timeout, trust_env=False
        ) as client:
            params = {
                "department": department,
                "category": category,
                "query": query,
                "offset": offset,
                "limit": limit,
            }
            me_task = client.get("/api/v1/users/me")
            users_task = client.get("/api/v1/users")
            feed_task = client.get("/api/v1/posts", params=params)
            health_task = client.get("/api/v1/health")

            me_res, users_res, feed_res, health_res = await asyncio.gather(
                me_task, users_task, feed_task, health_task
            )
            me_res.raise_for_status()
            users_res.raise_for_status()
            feed_res.raise_for_status()
            health_res.raise_for_status()

            return {
                "me": me_res.json(),
                "users": users_res.json(),
                "feed": feed_res.json(),
                "health": health_res.json(),
            }

    async def fetch_thread_and_peer_key(self, peer_username: str) -> Dict[str, Any]:
        """Concurrently retrieve E2EE message history and the peer's public key."""
        async with httpx.AsyncClient(
            base_url=self.base_url, headers=self._headers(), timeout=self.timeout, trust_env=False
        ) as client:
            msg_task = client.get(f"/api/v1/messages/{peer_username}")
            key_task = client.get(f"/api/v1/users/{peer_username}/public-key")
            msg_res, key_res = await asyncio.gather(msg_task, key_task)
            msg_res.raise_for_status()
            key_res.raise_for_status()
            return {
                "messages": msg_res.json(),
                "peer_key": key_res.json(),
            }


async def dispatch_webhook_events(
    webhooks: List[Dict[str, Any]],
    event_type: str,
    payload: Dict[str, Any],
    signing_secret: str,
) -> List[Dict[str, Any]]:
    """Concurrently deliver HMAC-signed JSON webhook events to registered LAN endpoints."""
    if not webhooks:
        return []

    body_bytes = json.dumps({"event": event_type, "data": payload}, separators=(",", ":")).encode(
        "utf-8"
    )
    signature = hmac.new(signing_secret.encode("utf-8"), body_bytes, hashlib.sha256).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "X-IntraSocial-Event": event_type,
        "X-IntraSocial-Signature": f"sha256={signature}",
    }

    async def _send_one(client: httpx.AsyncClient, hook: Dict[str, Any]) -> Dict[str, Any]:
        try:
            resp = await client.post(hook["target_url"], content=body_bytes, headers=headers)
            return {
                "webhook": hook["name"],
                "url": hook["target_url"],
                "status_code": resp.status_code,
                "ok": 200 <= resp.status_code < 300,
            }
        except Exception as exc:
            return {
                "webhook": hook["name"],
                "url": hook["target_url"],
                "status_code": 0,
                "ok": False,
                "error": str(exc),
            }

    async with httpx.AsyncClient(timeout=3.0, trust_env=False) as client:
        results = await asyncio.gather(*[_send_one(client, hook) for hook in webhooks])
    return list(results)
