"""Persistent report artifacts and append-only audit events."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


class GeneratedReport(Base):
    __tablename__ = "generated_reports"

    __table_args__ = (
        UniqueConstraint(
            "id", "assessment_id",
            name="uq_generated_report_assessment",
        ),
        CheckConstraint(
            "report_type IN ('comprehensive', "
            "'executive_summary', 'technical_findings')",
            name="ck_generated_report_type",
        ),
        CheckConstraint(
            "format IN ('PDF', 'HTML', 'DOCX')",
            name="ck_generated_report_format",
        ),
        CheckConstraint(
            "artifact_digest ~ '^[0-9a-f]{64}$' "
            "AND snapshot_digest ~ '^[0-9a-f]{64}$'",
            name="ck_generated_report_digest",
        ),
        CheckConstraint(
            "size_bytes > 0 AND size_bytes <= 33554432 "
            "AND octet_length(artifact) = size_bytes",
            name="ck_generated_report_size",
        ),
        CheckConstraint(
            "encode(sha256(artifact), 'hex') = artifact_digest",
            name="ck_generated_report_artifact_integrity",
        ),
        CheckConstraint(
            "jsonb_typeof(snapshot) = 'object' "
            "AND (snapshot->'assessment'->>'id') "
            "IS NOT DISTINCT FROM assessment_id::text",
            name="ck_generated_report_snapshot",
        ),
        CheckConstraint(
            "schema_version > 0",
            name="ck_generated_report_schema_version",
        ),
        Index(
            "ix_generated_reports_assessment",
            "assessment_id", "generated_at", "id",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, default=uuid4
    )
    assessment_id: Mapped[UUID] = mapped_column(
        ForeignKey("assessments.id"), nullable=False
    )
    generated_by: Mapped[UUID] = mapped_column(
        ForeignKey("users.id"), nullable=False
    )
    name: Mapped[str] = mapped_column(String(300))
    report_type: Mapped[str] = mapped_column(String(32))
    format: Mapped[str] = mapped_column(String(8))
    filename: Mapped[str] = mapped_column(String(255))
    media_type: Mapped[str] = mapped_column(String(120))
    schema_version: Mapped[int] = mapped_column(Integer)
    snapshot: Mapped[dict] = mapped_column(JSONB)
    snapshot_digest: Mapped[str] = mapped_column(String(64))
    artifact: Mapped[bytes] = mapped_column(LargeBinary)
    artifact_digest: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    generated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class ReportEvent(Base):
    __tablename__ = "report_events"

    __table_args__ = (
        ForeignKeyConstraint(
            ["report_id", "assessment_id"],
            ["generated_reports.id",
             "generated_reports.assessment_id"],
            name="fk_report_event_assessment",
        ),
        CheckConstraint(
            "action IN ('Generated', 'GenerationFailed', "
            "'Previewed', 'Downloaded')",
            name="ck_report_event_action",
        ),
        CheckConstraint(
            "(action = 'GenerationFailed' "
            "AND report_id IS NULL "
            "AND reason_code IS NOT NULL) OR "
            "(action <> 'GenerationFailed' "
            "AND report_id IS NOT NULL)",
            name="ck_report_event_binding",
        ),
        Index(
            "ix_report_events_assessment",
            "assessment_id", "occurred_at", "id",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        primary_key=True, default=uuid4
    )
    assessment_id: Mapped[UUID] = mapped_column(
        ForeignKey("assessments.id"), nullable=False
    )
    report_id: Mapped[UUID | None] = mapped_column(
        nullable=True
    )
    actor_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id"), nullable=False
    )
    action: Mapped[str] = mapped_column(String(32))
    reason_code: Mapped[str | None] = mapped_column(
        String(80)
    )
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )
