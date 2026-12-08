"""Python generator pipelines for memory-efficient, lazy social media feed and comment loading."""

from __future__ import annotations

from typing import Generator, Iterable, List, Optional

from app.models.entities import Comment, Post
from app.services.database import Database


def stream_feed_batches(
    db: Database,
    batch_size: int = 10,
    start_offset: int = 0,
    department: Optional[str] = None,
    category: Optional[str] = None,
    query: Optional[str] = None,
) -> Generator[List[Post], None, None]:
    """Yield bounded batches of Post objects lazily without loading the entire feed table."""
    offset = max(0, start_offset)
    safe_batch = max(1, min(batch_size, 50))
    while True:
        batch = db.fetch_posts_slice(
            limit=safe_batch,
            offset=offset,
            department=department,
            category=category,
            query=query,
        )
        if not batch:
            break
        yield batch
        if len(batch) < safe_batch:
            break
        offset += len(batch)


def iter_posts(
    db: Database,
    batch_size: int = 10,
    department: Optional[str] = None,
    category: Optional[str] = None,
    query: Optional[str] = None,
) -> Generator[Post, None, None]:
    """Stream individual Post entities across lazy database batches."""
    for batch in stream_feed_batches(
        db=db,
        batch_size=batch_size,
        department=department,
        category=category,
        query=query,
    ):
        for post in batch:
            yield post


def filter_posts_by_author(
    posts: Iterable[Post], author_username: Optional[str] = None
) -> Generator[Post, None, None]:
    """Composable generator stage filtering an incoming post stream by author."""
    target = author_username.strip().lower() if author_username else None
    for post in posts:
        if not target or post.author_username == target:
            yield post


def stream_comments(
    db: Database, post_id: str, batch_size: int = 20
) -> Generator[Comment, None, None]:
    """Lazily yield Comment entities for a post in bounded chunks."""
    offset = 0
    safe_batch = max(1, min(batch_size, 100))
    while True:
        chunk = db.fetch_comments_slice(post_id=post_id, limit=safe_batch, offset=offset)
        if not chunk:
            break
        for comment in chunk:
            yield comment
        if len(chunk) < safe_batch:
            break
        offset += len(chunk)
