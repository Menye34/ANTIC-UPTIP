"""Report generation, persistence and artifact integrity."""

import hmac
import json
from hashlib import sha256
from uuid import UUID, uuid4

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .assessment_routes import accessible
from .models import Assessment, GeneratedReport, ReportEvent, User
from .report_data import collect_report_snapshot
from .report_renderers import render_report
from .report_schemas import (
    GenerateReportRequest,
    REPORT_TYPE_LABELS,
)
from .security import can_activate


def require_report_access(
    db: Session,
    assessment_id: UUID,
    user: User,
):
    if user.role != "Security Analyst" or not can_activate(user):
        raise HTTPException(403)

    assessment = db.scalar(
        select(Assessment).where(
            Assessment.id == assessment_id,
            accessible(user),
        )
    )

    if assessment is None:
        raise HTTPException(404)

    if assessment.status != "Finding Review":
        raise HTTPException(
            409,
            detail="Testing must be completed before accessing reports.",
        )

    return assessment


def snapshot_digest(snapshot: dict) -> str:
    encoded = json.dumps(
        snapshot,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")

    return sha256(encoded).hexdigest()


def generate_report(
    db: Session,
    assessment_id: UUID,
    user: User,
    body: GenerateReportRequest,
):
    require_report_access(db, assessment_id, user)

    snapshot = collect_report_snapshot(
        db, assessment_id, user
    )

    artifact = render_report(
        snapshot,
        body.report_type,
        body.format,
    )

    payload = snapshot.model_dump(mode="json")

    report = GeneratedReport(
        id=uuid4(),
        assessment_id=assessment_id,
        generated_by=user.id,
        name=(
            f"{snapshot.assessment.name} — "
            f"{REPORT_TYPE_LABELS[body.report_type]}"
        )[:300],
        report_type=body.report_type,
        format=body.format,
        filename=artifact.filename,
        media_type=artifact.media_type,
        schema_version=snapshot.schema_version,
        snapshot=payload,
        snapshot_digest=snapshot_digest(payload),
        artifact=artifact.content,
        artifact_digest=artifact.digest,
        size_bytes=artifact.size_bytes,
        generated_at=snapshot.generated_at,
    )

    db.add(report)
    db.flush()

    record_report_event(
        db,
        assessment_id,
        user.id,
        "Generated",
        report_id=report.id,
    )

    return report


def record_report_event(
    db: Session,
    assessment_id: UUID,
    actor_id: UUID,
    action: str,
    *,
    report_id: UUID | None = None,
    reason_code: str | None = None,
):
    db.add(ReportEvent(
        id=uuid4(),
        assessment_id=assessment_id,
        report_id=report_id,
        actor_id=actor_id,
        action=action,
        reason_code=reason_code,
    ))


def get_report(
    db: Session,
    assessment_id: UUID,
    report_id: UUID,
    user: User,
):
    require_report_access(db, assessment_id, user)

    report = db.scalar(
        select(GeneratedReport).where(
            GeneratedReport.id == report_id,
            GeneratedReport.assessment_id == assessment_id,
        )
    )

    if report is None:
        raise HTTPException(404)

    return report


def verify_artifact(report: GeneratedReport):
    if (
        len(report.artifact) != report.size_bytes
        or not hmac.compare_digest(
            sha256(report.artifact).hexdigest(),
            report.artifact_digest,
        )
        or not hmac.compare_digest(
            snapshot_digest(report.snapshot),
            report.snapshot_digest,
        )
    ):
        raise HTTPException(
            503,
            detail="Report integrity verification failed.",
        )


def report_metadata(report: GeneratedReport) -> dict:
    return {
        "id": str(report.id),
        "assessment_id": str(report.assessment_id),
        "name": report.name,
        "report_type": report.report_type,
        "format": report.format,
        "filename": report.filename,
        "media_type": report.media_type,
        "size_bytes": report.size_bytes,
        "artifact_digest": report.artifact_digest,
        "generated_at": report.generated_at,
        "generated_by": str(report.generated_by),
        "status": "Generated",
    }
