"""Python decorators for login authentication, role-based access control, rate limiting, and audit logging."""

from __future__ import annotations

import functools
import inspect
import threading
import time
from collections import defaultdict, deque
from typing import Any, Callable, Deque, Dict, Optional

from fastapi import HTTPException, status

from app.models.entities import User


class AuthContextError(PermissionError):
    """Raised when an unauthenticated or unauthorized call is attempted outside FastAPI."""


def _extract_user(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Optional[User]:
    """Locate the authenticated User object from function arguments or keyword arguments."""
    candidate = kwargs.get("current_user")
    if isinstance(candidate, User):
        return candidate
    for arg in args:
        if isinstance(arg, User):
            return arg
    return None


def _raise_auth_error(message: str, status_code: int) -> None:
    raise HTTPException(status_code=status_code, detail=message)


def require_auth(func: Callable[..., Any]) -> Callable[..., Any]:
    """Decorator enforcing that an active, authenticated User is present before execution."""

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_user(args, kwargs)
            if user is None or not user.is_active:
                _raise_auth_error("Authentication required.", status.HTTP_401_UNAUTHORIZED)
            return await func(*args, **kwargs)

        return async_wrapper

    @functools.wraps(func)
    def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
        user = _extract_user(args, kwargs)
        if user is None or not user.is_active:
            raise AuthContextError("Authentication required.")
        return func(*args, **kwargs)

    return sync_wrapper


def require_role(*allowed_roles: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing role-based access control (e.g. @require_role('admin'))."""
    allowed = set(allowed_roles)

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                user = _extract_user(args, kwargs)
                if user is None or not user.is_active:
                    _raise_auth_error("Authentication required.", status.HTTP_401_UNAUTHORIZED)
                if user.role not in allowed:
                    _raise_auth_error(
                        f"Access denied. Required role: {', '.join(sorted(allowed))}.",
                        status.HTTP_403_FORBIDDEN,
                    )
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            user = _extract_user(args, kwargs)
            if user is None or not user.is_active:
                raise AuthContextError("Authentication required.")
            if user.role not in allowed:
                raise AuthContextError(
                    f"Access denied. Required role: {', '.join(sorted(allowed))}."
                )
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


_rate_buckets: Dict[str, Deque[float]] = defaultdict(deque)
_rate_lock = threading.Lock()


def rate_limit(max_calls: int, window_seconds: int, key_prefix: str = "") -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator enforcing a sliding-window rate limit per authenticated user or endpoint."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        scope = key_prefix or func.__name__

        def _check(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            user = _extract_user(args, kwargs)
            actor = user.username if user else "anonymous"
            bucket_key = f"{scope}:{actor}"
            now = time.monotonic()
            with _rate_lock:
                bucket = _rate_buckets[bucket_key]
                while bucket and (now - bucket[0]) > window_seconds:
                    bucket.popleft()
                if len(bucket) >= max_calls:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail=f"Rate limit exceeded for {scope}. Please retry shortly.",
                    )
                bucket.append(now)

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                _check(args, kwargs)
                return await func(*args, **kwargs)

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            _check(args, kwargs)
            return func(*args, **kwargs)

        return sync_wrapper

    return decorator


def audit_log(action: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator recording security-relevant actions into the database audit log."""

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        def _record(args: tuple[Any, ...], kwargs: dict[str, Any], outcome: str) -> None:
            from app.services.database import get_database

            user = _extract_user(args, kwargs)
            actor = user.username if user else str(kwargs.get("username", "system"))
            try:
                get_database().record_audit(actor=actor, action=action, details=outcome)
            except Exception:
                pass

        if inspect.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                try:
                    result = await func(*args, **kwargs)
                    _record(args, kwargs, "success")
                    return result
                except Exception as exc:
                    _record(args, kwargs, f"failed:{type(exc).__name__}")
                    raise

            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            try:
                result = func(*args, **kwargs)
                _record(args, kwargs, "success")
                return result
            except Exception as exc:
                _record(args, kwargs, f"failed:{type(exc).__name__}")
                raise

        return sync_wrapper

    return decorator
