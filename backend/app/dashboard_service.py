"""Read-only aggregation of authorized Analyst Dashboard data."""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .assessment_routes import accessible
from .models import Assessment, User
from .findings_models import ConsolidatedFinding
from .dashboard_schemas import DashboardSeverity


ACTIVE_STATUSES = ('Testing', 'Finding Review')

SEVERITIES = ('Critical', 'High', 'Medium', 'Low')

# Dashboard overview display limits.
DASHBOARD_ASSESSMENT_LIMIT = 3
DASHBOARD_ACTIVITY_LIMIT = 3
DASHBOARD_ATTENTION_LIMIT = 3


def authorized_assessment_ids(user: User):
    """Restrict Dashboard queries to accessible assessments."""
    return select(Assessment.id).where(accessible(user))


def load_assessments(db: Session, user: User):
    """Retrieve assessments accessible to the authenticated analyst."""
    return list(db.scalars(
        select(Assessment)
        .where(accessible(user))
        .order_by(
            Assessment.updated_at.desc(),
            Assessment.id,
        )
    ).all())


def count_active_assessments(db: Session, user: User) -> int:
    """Count assessments currently in Testing or Finding Review."""
    return int(db.scalar(
        select(func.count(Assessment.id))
        .where(
            accessible(user),
            Assessment.status.in_(ACTIVE_STATUSES),
        )
    ) or 0)


def load_finding_statistics(
    db: Session,
    user: User,
) -> DashboardSeverity:
    """Aggregate consolidated findings by supported severity."""
    rows = db.execute(
        select(
            ConsolidatedFinding.severity,
            func.count(ConsolidatedFinding.id),
        )
        .where(
            ConsolidatedFinding.assessment_id.in_(
                authorized_assessment_ids(user)
            )
        )
        .group_by(ConsolidatedFinding.severity)
    ).all()

    counts = dict.fromkeys(SEVERITIES, 0)

    for severity, count in rows:
        counts[severity] = int(count)

    return DashboardSeverity(
        critical=counts['Critical'],
        high=counts['High'],
        medium=counts['Medium'],
        low=counts['Low'],
    )


def count_testing_results(db: Session, user: User) -> int:
    """Count eligible normalized observations in active assessments."""
    from sqlalchemy import and_

    from .models import BaselineExecutionRequest
    from .execution_persistence import (
        SecurityObservation,
        ResultProcessingOutcome,
        ScannerEvidence,
        ExecutionAttempt,
    )
    from .recommended_test_queue import RecommendedTestJob
    from .recommended_normalization_models import (
        RecommendedObservation,
        RecommendedProcessingOutcome,
    )

    active_ids = select(Assessment.id).where(
        accessible(user),
        Assessment.status.in_(ACTIVE_STATUSES),
    )

    baseline_count = db.scalar(
        select(func.count(SecurityObservation.id))
        .select_from(SecurityObservation)
        .join(
            ResultProcessingOutcome,
            and_(
                ResultProcessingOutcome.id
                == SecurityObservation.processing_id,
                ResultProcessingOutcome.evidence_id
                == SecurityObservation.evidence_id,
                ResultProcessingOutcome.attempt_id
                == SecurityObservation.attempt_id,
                ResultProcessingOutcome.request_id
                == SecurityObservation.request_id,
                ResultProcessingOutcome.assessment_id
                == SecurityObservation.assessment_id,
                ResultProcessingOutcome.target_id
                == SecurityObservation.target_id,
            ),
        )
        .join(
            ScannerEvidence,
            and_(
                ScannerEvidence.id == SecurityObservation.evidence_id,
                ScannerEvidence.attempt_id
                == SecurityObservation.attempt_id,
                ScannerEvidence.request_id
                == SecurityObservation.request_id,
                ScannerEvidence.assessment_id
                == SecurityObservation.assessment_id,
                ScannerEvidence.target_id
                == SecurityObservation.target_id,
            ),
        )
        .join(
            ExecutionAttempt,
            and_(
                ExecutionAttempt.id == SecurityObservation.attempt_id,
                ExecutionAttempt.request_id
                == SecurityObservation.request_id,
                ExecutionAttempt.assessment_id
                == SecurityObservation.assessment_id,
                ExecutionAttempt.target_id
                == SecurityObservation.target_id,
            ),
        )
        .join(
            BaselineExecutionRequest,
            and_(
                BaselineExecutionRequest.id
                == SecurityObservation.request_id,
                BaselineExecutionRequest.assessment_id
                == SecurityObservation.assessment_id,
                BaselineExecutionRequest.target_id
                == SecurityObservation.target_id,
            ),
        )
        .where(
            SecurityObservation.assessment_id.in_(active_ids),
            SecurityObservation.is_partial.is_(False),
            ScannerEvidence.is_partial.is_(False),
            ResultProcessingOutcome.is_partial.is_(False),
            ResultProcessingOutcome.status == 'Succeeded',
            ExecutionAttempt.status == 'Succeeded',
            BaselineExecutionRequest.status == 'Completed',
        )
    ) or 0

    recommended_count = db.scalar(
        select(func.count(RecommendedObservation.id))
        .select_from(RecommendedObservation)
        .join(
            RecommendedProcessingOutcome,
            and_(
                RecommendedProcessingOutcome.id
                == RecommendedObservation.processing_id,
                RecommendedProcessingOutcome.job_id
                == RecommendedObservation.job_id,
                RecommendedProcessingOutcome.assessment_id
                == RecommendedObservation.assessment_id,
                RecommendedProcessingOutcome.target_id
                == RecommendedObservation.target_id,
            ),
        )
        .join(
            RecommendedTestJob,
            and_(
                RecommendedTestJob.id
                == RecommendedObservation.job_id,
                RecommendedTestJob.assessment_id
                == RecommendedObservation.assessment_id,
                RecommendedTestJob.target_id
                == RecommendedObservation.target_id,
            ),
        )
        .where(
            RecommendedObservation.assessment_id.in_(active_ids),
            RecommendedObservation.is_partial.is_(False),
            RecommendedProcessingOutcome.status == 'Succeeded',
            RecommendedTestJob.status == 'Completed',
            RecommendedTestJob.termination_verified.is_(True),
            RecommendedTestJob.output_partial.is_(False),
            RecommendedTestJob.output_digest
            == RecommendedProcessingOutcome.output_digest,
        )
    ) or 0

    return int(baseline_count) + int(recommended_count)


def assessment_current_work(
    status: str,
    executions: list[tuple[str, str]],
    finding_count: int,
) -> str:
    """Derive a concise assessment progress description."""

    if status == 'Draft':
        return 'Setup incomplete'

    if status == 'Ready':
        return 'Ready for testing'

    if status == 'Finding Review':
        if finding_count == 0:
            return 'No security findings'

        label = 'finding' if finding_count == 1 else 'findings'
        return f'{finding_count} {label} available'

    running = [
        tool for tool, state in executions
        if state == 'Running'
    ]

    if len(running) == 1:
        return f'{running[0]} scan running'

    if len(running) > 1:
        return f'{len(running)} tests running'

    queued = sum(
        state == 'Queued'
        for _, state in executions
    )

    if queued:
        label = 'test' if queued == 1 else 'tests'
        return f'{queued} {label} queued'

    if any(
        state in ('Failed', 'Blocked', 'Stopped', 'Cancelled')
        for _, state in executions
    ):
        return 'Testing requires attention'

    if any(
        state == 'Completed'
        for _, state in executions
    ):
        return 'Testing results available'

    return 'Awaiting testing activity'


def load_dashboard_assessments(db: Session, user: User):
    """Build assessment summaries from authorized persisted records."""
    from collections import defaultdict

    from .models import BaselineExecutionRequest
    from .recommended_test_queue import RecommendedTestJob
    from .dashboard_schemas import DashboardAssessment

    assessments = load_assessments(db, user)[:DASHBOARD_ASSESSMENT_LIMIT]

    if not assessments:
        return []

    authorized_ids = authorized_assessment_ids(user)

    executions = defaultdict(list)

    for model in (BaselineExecutionRequest, RecommendedTestJob):
        rows = db.execute(
            select(
                model.assessment_id,
                model.tool,
                model.status,
            )
            .where(model.assessment_id.in_(authorized_ids))
        ).all()

        for assessment_id, tool, status in rows:
            executions[assessment_id].append((tool, status))

    finding_counts = dict(db.execute(
        select(
            ConsolidatedFinding.assessment_id,
            func.count(ConsolidatedFinding.id),
        )
        .where(
            ConsolidatedFinding.assessment_id.in_(authorized_ids)
        )
        .group_by(ConsolidatedFinding.assessment_id)
    ).all())

    return [
        DashboardAssessment(
            id=assessment.id,
            name=assessment.name,
            status=assessment.status,
            current_work=assessment_current_work(
                assessment.status,
                executions[assessment.id],
                finding_counts.get(assessment.id, 0),
            ),
            end_date=assessment.end_date,
            updated_at=assessment.updated_at,
        )
        for assessment in assessments
    ]


TOOL_METADATA = {
    'nmap': (
        'Nmap',
        'Network discovery and service identification',
    ),
    'zap': (
        'OWASP ZAP',
        'Web application security testing',
    ),
    'owasp zap': (
        'OWASP ZAP',
        'Web application security testing',
    ),
    'owasp_zap': (
        'OWASP ZAP',
        'Web application security testing',
    ),
    'nikto': (
        'Nikto',
        'Web server security assessment',
    ),
}


def load_dashboard_tools(db: Session):
    """Retrieve registered tools and their recorded states."""
    from .models import BaselineToolState
    from .dashboard_schemas import DashboardTool

    rows = db.execute(
        select(
            BaselineToolState.tool,
            BaselineToolState.state,
        )
        .order_by(BaselineToolState.tool)
    ).all()

    tools = []

    for tool, state in rows:
        name, description = TOOL_METADATA.get(
            tool.strip().lower(),
            (tool, 'Security testing tool'),
        )

        tools.append(
            DashboardTool(
                name=name,
                description=description,
                state=state,
            )
        )

    return tools


DASHBOARD_EXECUTION_EVENTS = (
    'dispatch_blocked',
    'execution_cancelled',
    'execution_finished',
    'scanner_started',
    'execution_started',
    'execution_completed',
    'execution_failed',
    'execution_stopped',
    'execution_blocked',
    'recommended_test_started',
    'recommended_test_completed',
    'recommended_test_failed',
)

ACTIVITY_TITLES = {
    'dispatch_blocked': 'Test blocked',
    'execution_finished': 'Test finished',
    'scanner_started': 'Test started',
    'assessment_created': 'Assessment created',
    'finding_identified': 'Finding identified',
    'execution_queued': 'Test queued',
    'execution_started': 'Test started',
    'execution_completed': 'Test completed',
    'execution_failed': 'Test failed',
    'execution_stopped': 'Test stopped',
    'execution_blocked': 'Test blocked',
    'execution_cancelled': 'Test cancelled',
    'recommended_test_queued': 'Recommended test queued',
    'recommended_test_started': 'Recommended test started',
    'recommended_test_completed': 'Recommended test completed',
    'recommended_test_failed': 'Recommended test failed',
}


def activity_title(event_type: str) -> str:
    """Convert recorded event types into readable activity labels."""
    return ACTIVITY_TITLES.get(
        event_type,
        event_type.replace('_', ' ').capitalize(),
    )


def load_recent_activity(
    db: Session,
    user: User,
    limit: int = DASHBOARD_ACTIVITY_LIMIT,
):
    """Return recent activities from the unified audit service."""

    from .audit_service import load_audit_events
    from .dashboard_schemas import DashboardActivity

    limit = max(1, min(limit, DASHBOARD_ACTIVITY_LIMIT))

    return [
        DashboardActivity(
            id=event.id,
            assessment_id=event.assessment_id,
            assessment_name=event.assessment_name,
            event_type=event.event_type,
            title=event.activity,
            occurred_at=event.occurred_at,
        )
        for event in load_audit_events(db, user)[:limit]
    ]


DEADLINE_WARNING_DAYS = 3


def deadline_attention(end_date, today):
    """Derive deadline alerts from calendar dates."""

    if end_date is None:
        return None

    remaining = (end_date - today).days

    if remaining < 0:
        return (
            'deadline_overdue',
            'Assessment deadline exceeded',
        )

    if remaining == 0:
        return (
            'deadline_approaching',
            'Assessment ends today',
        )

    if remaining == 1:
        return (
            'deadline_approaching',
            'Assessment ends tomorrow',
        )

    if remaining <= DEADLINE_WARNING_DAYS:
        return (
            'deadline_approaching',
            f'Assessment ends in {remaining} days',
        )

    return None


def load_dashboard_attention(db: Session, user: User):
    """Derive attention items from authorized assessment records."""
    from collections import defaultdict
    from datetime import datetime, timezone

    from .models import BaselineExecutionRequest
    from .recommended_test_queue import RecommendedTestJob
    from .dashboard_schemas import DashboardAttention

    assessments = load_assessments(db, user)

    if not assessments:
        return []

    authorized_ids = authorized_assessment_ids(user)

    finding_counts = dict(db.execute(
        select(
            ConsolidatedFinding.assessment_id,
            func.count(ConsolidatedFinding.id),
        )
        .where(
            ConsolidatedFinding.assessment_id.in_(
                authorized_ids
            )
        )
        .group_by(ConsolidatedFinding.assessment_id)
    ).all())

    execution_states = defaultdict(set)

    for model in (
        BaselineExecutionRequest,
        RecommendedTestJob,
    ):
        rows = db.execute(
            select(
                model.assessment_id,
                model.status,
            )
            .where(
                model.assessment_id.in_(authorized_ids)
            )
        ).all()

        for assessment_id, status in rows:
            execution_states[assessment_id].add(status)

    today = datetime.now(timezone.utc).date()

    attention = []

    def add_item(assessment, kind, title):
        attention.append(
            DashboardAttention(
                id=f'{assessment.id}:{kind}',
                assessment_id=assessment.id,
                assessment_name=assessment.name,
                title=title,
                kind=kind,
            )
        )

    for assessment in assessments:

        finding_count = finding_counts.get(
            assessment.id, 0
        )

        states = execution_states[assessment.id]

        if (
            assessment.status == 'Finding Review'
            and finding_count > 0
        ):
            label = (
                'finding' if finding_count == 1
                else 'findings'
            )

            add_item(
                assessment,
                'findings_available',
                f'{finding_count} security {label} available',
            )

        if assessment.status == 'Testing':

            if states.intersection({
                'Failed',
                'Blocked',
                'Stopped',
                'Cancelled',
            }):
                add_item(
                    assessment,
                    'testing_requires_attention',
                    'Testing requires attention',
                )

            if 'Completed' in states:
                add_item(
                    assessment,
                    'testing_results_available',
                    'Testing results available',
                )

        if assessment.status in (
            'Draft',
            'Ready',
            'Testing',
        ):
            deadline = deadline_attention(
                assessment.end_date,
                today,
            )

            if deadline:
                kind, title = deadline
                add_item(assessment, kind, title)

    priorities = {
        'testing_requires_attention': 0,
        'deadline_overdue': 1,
        'findings_available': 2,
        'deadline_approaching': 3,
        'testing_results_available': 4,
    }

    return sorted(
        attention,
        key=lambda item: priorities[item.kind],
    )[:DASHBOARD_ATTENTION_LIMIT]


def build_dashboard(db: Session, user: User):
    """Assemble the complete authorized Analyst Dashboard response."""
    from datetime import datetime, timezone

    from .dashboard_schemas import (
        DashboardAnalyst,
        DashboardSummary,
        DashboardResponse,
    )

    severity = load_finding_statistics(db, user)

    total_findings = (
        severity.critical
        + severity.high
        + severity.medium
        + severity.low
    )

    summary = DashboardSummary(
        active_assessments=count_active_assessments(db, user),
        total_findings=total_findings,
        critical_high_findings=(
            severity.critical + severity.high
        ),
        testing_results=count_testing_results(db, user),
    )

    return DashboardResponse(
        analyst=DashboardAnalyst(
            username=user.username,
        ),
        summary=summary,
        assessments=load_dashboard_assessments(db, user),
        severity=severity,
        tools=load_dashboard_tools(db),
        recent_activity=load_recent_activity(db, user),
        attention=load_dashboard_attention(db, user),
        generated_at=datetime.now(timezone.utc),
    )
