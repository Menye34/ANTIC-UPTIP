"""Authenticated report generation and artifact delivery."""

from uuid import UUID
import re

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select, text
from sqlalchemy.orm import Session, defer

from .assessment_routes import analyst
from .database import get_db, session_factory
from .models import GeneratedReport, User
from .report_schemas import GenerateReportRequest
from .testing_completion_routes import csrf_guard
from .report_service import (
    generate_report,
    get_report,
    record_report_event,
    report_metadata,
    require_report_access,
    verify_artifact,
)

router = APIRouter(
    prefix="/api/v1/assessments/{assessment_id}/reports",
    tags=["Reports"],
)


@router.post("", status_code=201)
def create_report(
    assessment_id: UUID,
    body: GenerateReportRequest,
    request: Request,
    user: User = Depends(analyst),
):
    actor_id = user.id

    with session_factory()() as db:
        db.execute(text(
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"
        ))

        actor = db.get(User, actor_id)
        if actor is None:
            raise HTTPException(401)

        csrf_guard(request, actor, db)
        require_report_access(db, assessment_id, actor)

        try:
            report = generate_report(
                db, assessment_id, actor, body
            )
            result = report_metadata(report)
            db.commit()
            return result

        except HTTPException:
            db.rollback()
            raise

        except Exception:
            db.rollback()

            try:
                actor = db.get(User, actor_id)
                if actor is None:
                    raise HTTPException(401)

                csrf_guard(request, actor, db)
                require_report_access(
                    db, assessment_id, actor
                )

                record_report_event(
                    db,
                    assessment_id,
                    actor_id,
                    "GenerationFailed",
                    reason_code="report_generation_failed",
                )
                db.commit()

            except Exception:
                db.rollback()

            raise HTTPException(
                503,
                detail="Report generation failed. Please try again.",
            ) from None


@router.get("")
def list_reports(
    assessment_id: UUID,
    response: Response,
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
):
    require_report_access(db, assessment_id, user)

    reports = db.scalars(
        select(GeneratedReport)
        .options(
            defer(GeneratedReport.artifact),
            defer(GeneratedReport.snapshot),
        )
        .where(
            GeneratedReport.assessment_id == assessment_id
        )
        .order_by(
            GeneratedReport.generated_at.desc(),
            GeneratedReport.id.desc(),
        )
        .limit(100)
    ).all()

    response.headers["Cache-Control"] = "no-store"

    return [report_metadata(report) for report in reports]


@router.get("/{report_id}")
def read_report(
    assessment_id: UUID,
    report_id: UUID,
    response: Response,
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
):
    report = get_report(
        db, assessment_id, report_id, user
    )

    response.headers["Cache-Control"] = "no-store"

    return report_metadata(report)


def deliver_report(
    db,
    assessment_id,
    report_id,
    user,
    request,
    *,
    preview,
):
    csrf_guard(request, user, db)

    report = get_report(
        db, assessment_id, report_id, user
    )

    verify_artifact(report)

    if preview and report.format == "DOCX":
        raise HTTPException(
            415,
            detail="DOCX preview is not currently supported. "
                   "Download the report to view it.",
        )

    filename = re.sub(
        r"[^A-Za-z0-9_.-]",
        "_",
        report.filename,
    )

    disposition = "inline" if preview else "attachment"

    response = Response(
        content=report.artifact,
        media_type=report.media_type,
        headers={
            "Content-Disposition":
                f'{disposition}; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy":
                "sandbox; default-src 'none'; "
                "style-src 'unsafe-inline'; "
                "base-uri 'none'; form-action 'none'",
            "Referrer-Policy": "no-referrer",
        },
    )

    record_report_event(
        db,
        assessment_id,
        user.id,
        "Previewed" if preview else "Downloaded",
        report_id=report.id,
    )

    db.commit()

    return response


@router.post("/{report_id}/preview")
def preview_report(
    assessment_id: UUID,
    report_id: UUID,
    request: Request,
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
):
    return deliver_report(
        db,
        assessment_id,
        report_id,
        user,
        request,
        preview=True,
    )


@router.post("/{report_id}/download")
def download_report(
    assessment_id: UUID,
    report_id: UUID,
    request: Request,
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
):
    return deliver_report(
        db,
        assessment_id,
        report_id,
        user,
        request,
        preview=False,
    )
