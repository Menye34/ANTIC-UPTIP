"""Read-only aggregation of authorized assessment audit events."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from .assessment_routes import accessible
from .models import (
    Assessment,
    User,
    AssessmentCreationEvent,
    ScopeEvent,
    AssessmentStartEvent,
    AssessmentStartAuthorization,
)
from .recommendation_review_models import RecommendationReviewEvent
from .testing_completion_models import TestingCompletionEvent
from .report_models import ReportEvent
from .audit_schemas import AuditEventDetails, AuditResource


def authorized_assessment_ids(user: User):
    return select(Assessment.id).where(accessible(user))


def resource(label, value):
    return AuditResource(label=label, value=str(value))


def make_event(
    *, event_id, assessment_id, assessment_name,
    timestamp, event_type, activity, activity_type,
    description, actor_id=None, username=None,
    system=False, status="Success", resources=None,
):
    actor_type = (
        "User" if actor_id is not None
        else "System" if system
        else "Unknown"
    )

    performed_by = (
        username or "Unknown user"
        if actor_id is not None
        else "UPTIP System" if system
        else "Unknown"
    )

    return AuditEventDetails(
        id=str(event_id),
        assessment_id=assessment_id,
        assessment_name=assessment_name,
        occurred_at=timestamp,
        event_type=event_type,
        activity=activity,
        activity_type=activity_type,
        actor_id=actor_id,
        performed_by=performed_by,
        actor_type=actor_type,
        status=status,
        resources=resources or [],
        description=description,
    )


def actor_event_rows(db, user, model):
    """Retrieve persisted events within authorized assessments."""
    return db.execute(
        select(model, Assessment.name, User.username)
        .join(
            Assessment,
            Assessment.id == model.assessment_id,
        )
        .outerjoin(User, User.id == model.actor_id)
        .where(accessible(user))
    ).all()


def load_core_events(db: Session, user: User):
    events = []

    # Assessment creation.
    for event, name, username in actor_event_rows(
        db, user, AssessmentCreationEvent
    ):
        events.append(make_event(
            event_id=f"creation:{event.assessment_id}",
            assessment_id=event.assessment_id,
            assessment_name=name,
            timestamp=event.occurred_at,
            event_type="assessment_created",
            activity="Assessment created",
            activity_type="Assessment Management",
            actor_id=event.actor_id,
            username=username,
            description="The assessment was created.",
        ))

    # Authorized scope changes.
    scope_actions = {
        "added": "Authorized scope added",
        "edited": "Authorized scope updated",
        "removed": "Authorized scope removed",
    }

    for event, name, username in actor_event_rows(
        db, user, ScopeEvent
    ):
        title = scope_actions[event.action]

        events.append(make_event(
            event_id=(
                f"scope:{event.assessment_id}:{event.revision}"
            ),
            assessment_id=event.assessment_id,
            assessment_name=name,
            timestamp=event.occurred_at,
            event_type=f"scope_{event.action}",
            activity=title,
            activity_type="Scope Management",
            actor_id=event.actor_id,
            username=username,
            description=title + ".",
            resources=[
                resource("Scope Entry ID", event.entry_id),
                resource("Scope Revision", event.revision),
            ],
        ))

    # Assessment start authorization.
    rows = db.execute(
        select(
            AssessmentStartEvent,
            AssessmentStartAuthorization,
            Assessment.name,
            User.username,
        )
        .join(
            AssessmentStartAuthorization,
            AssessmentStartAuthorization.id
            == AssessmentStartEvent.authorization_id,
        )
        .join(
            Assessment,
            Assessment.id
            == AssessmentStartAuthorization.assessment_id,
        )
        .outerjoin(
            User,
            User.id == AssessmentStartAuthorization.actor_id,
        )
        .where(accessible(user))
    ).all()

    for event, authorization, name, username in rows:
        events.append(make_event(
            event_id=f"start:{authorization.id}",
            assessment_id=authorization.assessment_id,
            assessment_name=name,
            timestamp=event.occurred_at,
            event_type="assessment_started",
            activity="Assessment started",
            activity_type="Assessment Management",
            actor_id=authorization.actor_id,
            username=username,
            description=(
                "Assessment execution was authorized. "
                f"Assessment status changed from "
                f"{event.from_status} to {event.to_status}."
            ),
            resources=[
                resource("Authorization Mode", authorization.mode),
                resource("Previous Status", event.from_status),
                resource("New Status", event.to_status),
            ],
        ))

    # Recommendation review history.
    for event, name, username in actor_event_rows(
        db, user, RecommendationReviewEvent
    ):
        outcome = event.outcome.lower()
        title = f"Recommendation {outcome}"

        events.append(make_event(
            event_id=f"recommendation:{event.id}",
            assessment_id=event.assessment_id,
            assessment_name=name,
            timestamp=event.decided_at,
            event_type=f"recommendation_{outcome}",
            activity=title,
            activity_type="Recommendation Review",
            actor_id=event.actor_id,
            username=username,
            description=f"The recommendation was {outcome}.",
            resources=[
                resource("Recommendation ID", event.recommendation_id),
                resource("Decision", event.outcome),
                resource("Revision", event.revision),
            ],
        ))

    # Testing completion.
    for event, name, username in actor_event_rows(
        db, user, TestingCompletionEvent
    ):
        events.append(make_event(
            event_id=f"testing-completion:{event.assessment_id}",
            assessment_id=event.assessment_id,
            assessment_name=name,
            timestamp=event.completed_at,
            event_type="testing_completion_confirmed",
            activity="Testing completion confirmed",
            activity_type="Test Execution",
            actor_id=event.actor_id,
            username=username,
            description="Testing completion was confirmed.",
        ))

    # Report activity.
    report_actions = {
        "Generated": ("Report generated", "Success"),
        "GenerationFailed": ("Report generation failed", "Failed"),
        "Previewed": ("Report previewed", "Success"),
        "Downloaded": ("Report downloaded", "Success"),
    }

    for event, name, username in actor_event_rows(
        db, user, ReportEvent
    ):
        title, status = report_actions[event.action]
        resources = []

        if event.report_id is not None:
            resources.append(resource("Report ID", event.report_id))

        if event.reason_code:
            resources.append(resource("Reason Code", event.reason_code))

        events.append(make_event(
            event_id=f"report:{event.id}",
            assessment_id=event.assessment_id,
            assessment_name=name,
            timestamp=event.occurred_at,
            event_type=f"report_{event.action.lower()}",
            activity=title,
            activity_type="Reporting",
            actor_id=event.actor_id,
            username=username,
            status=status,
            description=title + ".",
            resources=resources,
        ))

    return events


# Recorded execution event mappings.
EXECUTION_ACTIVITY = {
    "dispatch_blocked": ("Test blocked", "Blocked"),
    "execution_queued": ("Test queued", "Pending"),
    "execution_cancelled": ("Test cancelled", "Cancelled"),
    "execution_finished": ("Test finished", "Unknown"),
    "scanner_started": ("Test started", "In Progress"),
    "execution_started": ("Test started", "In Progress"),
    "execution_completed": ("Test completed", "Success"),
    "execution_failed": ("Test failed", "Failed"),
    "execution_stopped": ("Test stopped", "Cancelled"),
    "execution_blocked": ("Test blocked", "Blocked"),
    "recommended_test_queued": ("Recommended test queued", "Pending"),
    "recommended_test_started": ("Recommended test started", "In Progress"),
    "recommended_test_completed": ("Recommended test completed", "Success"),
    "recommended_test_failed": ("Recommended test failed", "Failed"),
}


EXECUTION_ACTIVITY.update({
    "execution_claimed": ("Test execution claimed", "In Progress"),
    "evidence_persisted": ("Test evidence saved", "Success"),
})


def execution_activity(event_type, details=None, reason_code=None):
    """Map recorded execution events to meaningful audit activities."""

    if event_type == "execution_finished":
        details = details or {}

        scanner = str(
            details.get("scanner_outcome", "")
        ).strip().lower()

        processing = str(
            details.get("processing_outcome", "")
        ).strip().lower()

        if scanner == "succeeded" and processing == "succeeded":
            return "Test completed", "Success"

        if scanner == "failed":
            return "Test execution failed", "Failed"

        if scanner == "succeeded" and processing == "failed":
            return "Test result processing failed", "Failed"

        if scanner in ("cancelled", "stopped"):
            return "Test cancelled", "Cancelled"

        if scanner == "blocked":
            return "Test blocked", "Blocked"

        if reason_code == "scanner_output_recorded":
            return "Test output recorded", "Success"

        return "Test finished", "Unknown"

    return EXECUTION_ACTIVITY.get(
        event_type,
        (event_type.replace("_", " ").capitalize(), "Unknown"),
    )


def load_execution_events(db: Session, user: User):
    """Retrieve baseline and recommended execution history."""

    from .execution_persistence import ExecutionEvent
    from .models import BaselineExecutionRequest, AssessmentTarget
    from .recommended_test_queue import (
        RecommendedTestEvent,
        RecommendedTestJob,
    )

    events = []

    # Baseline execution history.
    rows = db.execute(
        select(
            ExecutionEvent,
            Assessment.name,
            User.username,
            BaselineExecutionRequest.tool,
            AssessmentTarget.normalized_value,
        )
        .join(
            Assessment,
            Assessment.id == ExecutionEvent.assessment_id,
        )
        .outerjoin(User, User.id == ExecutionEvent.actor_id)
        .join(
            BaselineExecutionRequest,
            BaselineExecutionRequest.id == ExecutionEvent.request_id,
        )
        .outerjoin(
            AssessmentTarget,
            AssessmentTarget.id == ExecutionEvent.target_id,
        )
        .where(accessible(user))
    ).all()

    for event, name, username, tool, target in rows:
        title, status = execution_activity(
            event.event_type,
            details=event.details,
            reason_code=event.reason_code,
        )

        resources = [
            resource("Execution ID", event.request_id),
            resource("Security Tool", tool),
        ]

        if target:
            resources.append(resource("Target", target))

        if event.attempt_id:
            resources.append(resource("Attempt ID", event.attempt_id))

        if event.reason_code:
            resources.append(resource("Reason Code", event.reason_code))

        events.append(make_event(
            event_id=f"baseline:{event.id}",
            assessment_id=event.assessment_id,
            assessment_name=name,
            timestamp=event.occurred_at,
            event_type=event.event_type,
            activity=title,
            activity_type="Test Execution",
            actor_id=event.actor_id,
            username=username,
            system=event.system_origin is not None,
            status=status,
            description=title + ".",
            resources=resources,
        ))

    # Recommended execution history.
    rows = db.execute(
        select(
            RecommendedTestEvent,
            Assessment.name,
            RecommendedTestJob.tool,
            AssessmentTarget.normalized_value,
        )
        .join(
            Assessment,
            Assessment.id == RecommendedTestEvent.assessment_id,
        )
        .join(
            RecommendedTestJob,
            RecommendedTestJob.id == RecommendedTestEvent.job_id,
        )
        .outerjoin(
            AssessmentTarget,
            AssessmentTarget.id == RecommendedTestEvent.target_id,
        )
        .where(accessible(user))
    ).all()

    for event, name, tool, target in rows:
        title, status = execution_activity(
            event.event_type,
            reason_code=event.reason_code,
        )

        resources = [
            resource("Execution ID", event.job_id),
            resource("Security Tool", tool),
        ]

        if target:
            resources.append(resource("Target", target))

        if event.reason_code:
            resources.append(resource("Reason Code", event.reason_code))

        events.append(make_event(
            event_id=f"recommended:{event.id}",
            assessment_id=event.assessment_id,
            assessment_name=name,
            timestamp=event.occurred_at,
            event_type=event.event_type,
            activity=title,
            activity_type="Test Execution",
            status=status,
            description=title + ".",
            resources=resources,
        ))

    return events


def load_finding_events(db: Session, user: User):
    """Derive finding identification activity from persisted findings."""

    from .findings_models import ConsolidatedFinding

    rows = db.execute(
        select(
            ConsolidatedFinding.id,
            ConsolidatedFinding.assessment_id,
            Assessment.name,
            ConsolidatedFinding.created_at,
            ConsolidatedFinding.title,
            ConsolidatedFinding.severity,
            ConsolidatedFinding.affected_target,
            ConsolidatedFinding.source,
            ConsolidatedFinding.source_test,
        )
        .join(
            Assessment,
            Assessment.id == ConsolidatedFinding.assessment_id,
        )
        .where(accessible(user))
    ).all()

    events = []

    for row in rows:
        events.append(make_event(
            event_id=f"finding:{row.id}",
            assessment_id=row.assessment_id,
            assessment_name=row.name,
            timestamp=row.created_at,
            event_type="finding_identified",
            activity="Finding identified",
            activity_type="Finding Management",
            status="Success",
            description=f"A security finding was recorded: {row.title}.",
            resources=[
                resource("Finding", row.title),
                resource("Severity", row.severity),
                resource("Target", row.affected_target),
                resource("Detection Source", row.source),
                resource("Source Test", row.source_test),
                resource("Finding ID", row.id),
            ],
        ))

    return events


def load_target_events(db: Session, user: User):
    """Retrieve authorized historical target activities."""
    from .models import TargetEvent

    activities = {
        "added": "Target added",
        "edited": "Target updated",
        "removed": "Target removed",
        "revalidated": "Target revalidated",
    }

    events = []

    for event, name, username in actor_event_rows(
        db, user, TargetEvent
    ):
        before = event.before or {}
        after = event.after or {}
        snapshot = after or before

        title = activities[event.action]

        resources = [
            resource("Target ID", event.target_id),
            resource("Target", snapshot["value"]),
            resource("Target Type", snapshot["kind"]),
        ]

        if event.action == "added":
            description = (
                f"Target {after['value']} was added "
                "to the assessment."
            )

        elif event.action == "edited":
            description = (
                f"Target {before['value']} was updated."
            )

            if before["value"] != after["value"]:
                resources.extend([
                    resource("Previous Target", before["value"]),
                    resource("Updated Target", after["value"]),
                ])

        elif event.action == "removed":
            description = (
                f"Target {before['value']} was removed "
                "from the assessment."
            )

        else:
            description = (
                f"The scope classification of target "
                f"{snapshot['value']} was automatically "
                "revalidated."
            )

        if before.get("scope_status") != after.get("scope_status"):
            if before.get("scope_status"):
                resources.append(resource(
                    "Previous Scope Status",
                    before["scope_status"].replace("_", " ").title(),
                ))

            if after.get("scope_status"):
                resources.append(resource(
                    "Scope Status",
                    after["scope_status"].replace("_", " ").title(),
                ))

        if snapshot.get("scope_revision") is not None:
            resources.append(resource(
                "Scope Revision", snapshot["scope_revision"]
            ))

        events.append(make_event(
            event_id=f"target:{event.id}",
            assessment_id=event.assessment_id,
            assessment_name=name,
            timestamp=event.occurred_at,
            event_type=f"target_{event.action}",
            activity=title,
            activity_type="Target Management",
            actor_id=event.actor_id,
            username=username,
            system=(
                event.action == "revalidated"
                and event.actor_id is None
            ),
            status="Success",
            description=description,
            resources=resources,
        ))

    return events


def load_audit_events(db: Session, user: User):
    """Return normalized audit activities in chronological order."""

    events = (
        load_core_events(db, user)
        + load_execution_events(db, user)
        + load_finding_events(db, user)
        + load_target_events(db, user)
        + load_finding_revisions(db, user)
    )

    return sorted(
        events,
        key=lambda event: (event.occurred_at, event.id),
        reverse=True,
    )


def load_finding_revisions(db, user):
    from .findings_models import FindingRevision
    return [make_event(event_id=f'finding-edit:{event.id}', assessment_id=event.assessment_id,
        assessment_name=name, timestamp=event.occurred_at, event_type='finding_edited',
        activity='Finding edited', activity_type='Finding Management',
        description='Analyst updated finding classification or text; original scanner evidence was preserved.',
        actor_id=event.actor_id, username=username,
        resources=[resource('Finding', event.finding_id), resource('Revision', event.revision),
                   resource('Reason', event.reason), resource('Before', event.before), resource('After', event.after)])
        for event, name, username in actor_event_rows(db, user, FindingRevision)]
