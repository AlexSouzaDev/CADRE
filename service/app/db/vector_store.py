"""
pgvector store for event summary embeddings.
Used by the Enrichment node to retrieve similar past events.
"""
from __future__ import annotations

from uuid import UUID

import numpy as np
from pgvector.sqlalchemy import Vector
from sqlalchemy import Text, select
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from app.db.postgres import Base, AsyncSessionLocal

EMBEDDING_DIM = 1536  # text-embedding-3-small or equivalent


class EventEmbeddingModel(Base):
    __tablename__ = "event_embeddings"

    event_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True)
    summary: Mapped[str] = mapped_column(Text)
    embedding: Mapped[list[float]] = mapped_column(Vector(EMBEDDING_DIM))


async def upsert_embedding(
    session: AsyncSession,
    event_id: UUID,
    summary: str,
    embedding: list[float],
) -> None:
    stmt = """
        INSERT INTO event_embeddings (event_id, summary, embedding)
        VALUES (:event_id, :summary, :embedding)
        ON CONFLICT (event_id) DO UPDATE
        SET summary = EXCLUDED.summary, embedding = EXCLUDED.embedding
    """
    await session.execute(stmt, {
        "event_id": str(event_id),
        "summary": summary,
        "embedding": embedding,
    })
    await session.commit()


async def find_similar(
    session: AsyncSession,
    query_embedding: list[float],
    top_k: int = 5,
) -> list[tuple[UUID, str, float]]:
    """Return (event_id, summary, cosine_distance) for top_k similar events."""
    vec = np.array(query_embedding, dtype=np.float32).tolist()
    result = await session.execute(
        select(
            EventEmbeddingModel.event_id,
            EventEmbeddingModel.summary,
            EventEmbeddingModel.embedding.cosine_distance(vec).label("distance"),
        )
        .order_by("distance")
        .limit(top_k)
    )
    return [(row.event_id, row.summary, row.distance) for row in result]
