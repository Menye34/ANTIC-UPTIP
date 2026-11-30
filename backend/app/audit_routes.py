"""Authenticated read-only Analyst Audit Log endpoints."""

from datetime import datetime, timedelta, timezone
from typing import Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Response,
)
from sqlalchemy.orm import Session

from .assessment_routes import analyst
from .database import get_db
from .models import User
from .audit_service import load_audit_events
from .audit_schemas import (
    AuditEvent,
    AuditEventDetails,
    AuditAssessmentOption,
    AuditFilterOptions,
    AuditLogResponse,
)


router = APIRouter(
    prefix="/api/v1/analyst/audit-log",
    tags=["Analyst Audit Log"],
)


AUDIT_STATUSES = (
    "Success",
    "Failed",
    "Blocked",
    "Cancelled",
    "Pending",
    "In Progress",
    "Unknown",
)


def build_filter_options(events):
    """Build options from all authorized audit events."""

    assessments = {
        event.assessment_id: event.assessment_name
        for event in events
    }

    activity_types = sorted({
        event.activity_type
        for event in events
    })

    recorded_statuses = {
        event.status
        for event in events
    }

    return AuditFilterOptions(
        assessments=[
            AuditAssessmentOption(
                id=assessment_id,
                name=name,
            )
            for assessment_id, name in sorted(
                assessments.items(),
                key=lambda item: (
                    item[1].casefold(),
                    str(item[0]),
                ),
            )
        ],
        activity_types=activity_types,
        statuses=[
            status
            for status in AUDIT_STATUSES
            if status in recorded_statuses
        ],
    )


def date_cutoff(date_range):
    now = datetime.now(timezone.utc)

    if date_range == "today":
        return now.replace(
            hour=0,
            minute=0,
            second=0,
            microsecond=0,
        )

    days = {
        "7_days": 7,
        "30_days": 30,
        "90_days": 90,
    }.get(date_range)

    return (
        now - timedelta(days=days)
        if days is not None
        else None
    )


@router.get("", response_model=AuditLogResponse)
def get_audit_log(
    response: Response,
    search: str = Query(default="", max_length=250),
    assessment_id: UUID | None = None,
    activity_type: str = Query(default="", max_length=100),
    date_range: Literal[
        "", "today", "7_days", "30_days", "90_days"
    ] = "",
    status: Literal[
        "",
        "Success",
        "Failed",
        "Blocked",
        "Cancelled",
        "Pending",
        "In Progress",
        "Unknown",
    ] = "",
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=10, ge=1, le=100),
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
):
    """Return authorized, filtered and paginated audit events."""

    response.headers["Cache-Control"] = "no-store"

    events = load_audit_events(db, user)

    # Keep filter options independent of the current selection.
    options = build_filter_options(events)

    if assessment_id is not None:
        events = [
            event for event in events
            if event.assessment_id == assessment_id
        ]

    if activity_type:
        events = [
            event for event in events
            if event.activity_type == activity_type
        ]

    if status:
        events = [
            event for event in events
            if event.status == status
        ]

    cutoff = date_cutoff(date_range)

    if cutoff is not None:
        events = [
            event for event in events
            if event.occurred_at >= cutoff
        ]

    term = search.strip().casefold()

    if term:
        events = [
            event for event in events
            if any(
                term in value.casefold()
                for value in (
                    event.id,
                    event.activity,
                    event.activity_type,
                    event.assessment_name,
                    event.performed_by,
                    event.status,
                )
            )
        ]

    total = len(events)
    total_pages = (total + page_size - 1) // page_size

    # Handle a page that no longer exists.
    current_page = min(page, max(total_pages, 1))
    offset = (current_page - 1) * page_size

    page_events = events[offset:offset + page_size]

    return AuditLogResponse(
        events=[
            AuditEvent.model_validate(
                event.model_dump(
                    exclude={"resources", "description"}
                )
            )
            for event in page_events
        ],
        filters=options,
        total=total,
        page=current_page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get(
    "/{event_id}",
    response_model=AuditEventDetails,
)
def get_audit_event_details(
    event_id: str,
    response: Response,
    user: User = Depends(analyst),
    db: Session = Depends(get_db),
):
    """Return details of an event accessible to the analyst."""

    response.headers["Cache-Control"] = "no-store"

    for event in load_audit_events(db, user):
        if event.id == event_id:
            return event

    # Do not disclose whether an unauthorized event exists.
    raise HTTPException(
        status_code=404,
        detail="Audit event not found",
    )
