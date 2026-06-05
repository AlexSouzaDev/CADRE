"""SQLAlchemy async engine + models for incidents, approvals, and run logs."""
from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from app.config import get_settings

settings = get_settings()

# asyncpg requires postgresql+asyncpg:// scheme
_url = settings.database_url.replace("postgresql://", "postgresql+asyncpg://", 1)
engine = create_async_engine(_url, echo=False, pool_size=10, max_overflow=20)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


class IncidentModel(Base):
    __tablename__ = "incidents"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    run_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False)
    pipeline: Mapped[str] = mapped_column(String(32))  # "monolith" | "multiagent"
    severity: Mapped[str] = mapped_column(String(16))
    narrative: Mapped[str] = mapped_column(Text, default="")
    attack_chain: Mapped[list] = mapped_column(JSONB, default=list)
    affected_hosts: Mapped[list] = mapped_column(JSONB, default=list)
    time_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    time_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    proposed_actions: Mapped[list[ProposedActionModel]] = relationship(back_populates="incident")


class ProposedActionModel(Base):
    __tablename__ = "proposed_actions"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    incident_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True), ForeignKey("incidents.id"), nullable=False
    )
    action_type: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(256))
    rationale: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    reviewed_by: Mapped[str | None] = mapped_column(String(128), nullable=True)

    incident: Mapped[IncidentModel] = relationship(back_populates="proposed_actions")


class RunLogModel(Base):
    __tablename__ = "run_logs"

    id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, default=uuid4)
    run_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(64))
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # Full prompt/response stored as JSONB to support search; nullable for large payloads
    payload: Mapped[dict | None] = mapped_column(JSONB, nullable=True)


async def create_all() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_session() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session


# ── Approval store (source of truth for the executor gate) ────────────────────

async def fetch_proposed_action(session: AsyncSession, action_id: UUID):
    """
    Load a ProposedAction (schema object) from Postgres by ID, with the status
    read from the database row. Returns None if the row does not exist.

    This is the query behind the executor's store-layer gate: the status the
    executor sees is the persisted one, set by the human via the dashboard.
    """
    from sqlalchemy import select

    from app.schemas import ActionType, ApprovalStatus, ProposedAction

    row = (
        await session.execute(
            select(ProposedActionModel).where(ProposedActionModel.id == action_id)
        )
    ).scalar_one_or_none()
    if row is None:
        return None
    return ProposedAction(
        action_id=row.id,
        incident_id=row.incident_id,
        action_type=ActionType(row.action_type),
        target=row.target,
        rationale=row.rationale,
        status=ApprovalStatus(row.status),
    )


class PostgresApprovalStore:
    """
    Postgres-backed `ApprovalStore` for the executor gate.

    Usage (in an async worker):
        store = PostgresApprovalStore(session)
        action = await store.get_action_async(action_id)
        # then hand to execute_approved(action, run_id)

    The status always comes from the persisted row, so a caller cannot bypass
    the gate with an in-memory 'approved' object.
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_action_async(self, action_id: UUID):
        return await fetch_proposed_action(self._session, action_id)
