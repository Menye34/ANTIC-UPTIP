"""Collect verified assessment data for security reports."""

import hmac

from fastapi import HTTPException
from sqlalchemy import select

from .assessment_routes import accessible
from .security import can_activate
from .models import (
    Assessment,
    AssessmentAssignment,
    AssessmentTarget,
    ScopeEntry,
    TestingCompletionEvent,
    User,
)
from .findings_models import ConsolidatedFinding
from .testing_completion_service import (
    VERSION,
    canonical_digest,
    load_state,
    snapshot_inputs,
)
from .report_schemas import (
    ReportAssessment,
    ReportCompletion,
    ReportScopeEntry,
    ReportTarget,
)


def verify_report_eligibility(db, assessment_id, user):
    """Verify access, lifecycle and completion integrity."""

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
            detail="Testing must be completed before generating a report.",
        )

    receipt = db.get(TestingCompletionEvent, assessment_id)

    if receipt is None:
        raise HTTPException(
            409,
            detail="Testing completion receipt is missing.",
        )

    try:
        stored = receipt.snapshot
        contract = stored["_completion_contract"]
        inputs = contract["inputs"]
        digest = contract["snapshot_digest"]

        summary = {
            key: value
            for key, value in stored.items()
            if key != "_completion_contract"
        }

        if contract["schema_version"] != VERSION:
            raise ValueError("Unsupported completion version")

        if inputs["schema_version"] != VERSION:
            raise ValueError("Inconsistent completion version")

        if inputs["assessment_id"] != str(assessment.id):
            raise ValueError("Assessment mismatch")

        if inputs["lifecycle_status"] != "Testing":
            raise ValueError("Invalid completion lifecycle")

        if receipt.actor_id != assessment.creator_id:
            raise ValueError("Invalid completion actor")

        expected_digest = canonical_digest({
            "inputs": inputs,
            "summary": summary,
        })

        if not hmac.compare_digest(digest, expected_digest):
            raise ValueError("Completion digest mismatch")

        if summary["blockers"]:
            raise ValueError("Completion contains unresolved blockers")

        identities = inputs["candidate_identities"]

        if not isinstance(identities, list):
            raise ValueError("Missing candidate identities")

        if len(set(identities)) != len(identities):
            raise ValueError("Duplicate candidate identities")

        if summary["candidate_findings"] != len(identities):
            raise ValueError("Inconsistent finding count")

        state = load_state(db, assessment_id, user)
        current_inputs = snapshot_inputs(state)

        # Completion occurred before the lifecycle transition.
        current_inputs["lifecycle_status"] = "Testing"

        if canonical_digest(current_inputs) != canonical_digest(inputs):
            raise ValueError("Assessment inputs changed after completion")

        persisted = set(db.scalars(
            select(ConsolidatedFinding.identity_key).where(
                ConsolidatedFinding.assessment_id == assessment_id
            )
        ).all())

        if persisted != set(identities):
            raise ValueError("Persisted findings do not match completion")

        completion = ReportCompletion(
            completed_at=receipt.completed_at,
            schema_version=contract["schema_version"],
            snapshot_digest=digest,
            findings_verified=True,
        )

    except (KeyError, TypeError, ValueError, AttributeError):
        raise HTTPException(
            409,
            detail="Assessment completion integrity could not be verified.",
        ) from None

    return assessment, completion


def collect_assessment(db, assessment, completion):
    """Collect assessment metadata without sensitive user fields."""

    lead = db.scalar(
        select(User.username).where(
            User.id == assessment.lead_analyst_id
        )
    )

    if lead is None:
        raise HTTPException(
            503,
            detail="Assessment lead analyst could not be verified.",
        )

    assigned = db.scalars(
        select(User.username)
        .join(
            AssessmentAssignment,
            AssessmentAssignment.analyst_id == User.id,
        )
        .where(
            AssessmentAssignment.assessment_id == assessment.id
        )
        .order_by(User.username)
    ).all()

    return ReportAssessment(
        id=assessment.id,
        reference=assessment.reference,
        name=assessment.name,
        description=assessment.description,
        status=assessment.status,
        lead_analyst=lead,
        assigned_analysts=tuple(assigned),
        planned_start_date=assessment.start_date,
        planned_end_date=assessment.end_date,
        created_at=assessment.created_at,
        testing_completed_at=completion.completed_at,
    )


def collect_scope(db, assessment_id):
    """Collect authorized assessment scope."""

    rows = db.scalars(
        select(ScopeEntry)
        .where(ScopeEntry.assessment_id == assessment_id)
        .order_by(ScopeEntry.normalized_value, ScopeEntry.id)
    ).all()

    return tuple(
        ReportScopeEntry(
            id=row.id,
            kind=row.kind,
            value=row.normalized_value,
            tcp_ports=tuple(row.tcp_ports or ()),
        )
        for row in rows
    )


def collect_targets(db, assessment_id):
    """Collect assessment targets and scope classifications."""

    rows = db.scalars(
        select(AssessmentTarget)
        .where(AssessmentTarget.assessment_id == assessment_id)
        .order_by(AssessmentTarget.normalized_value, AssessmentTarget.id)
    ).all()

    return tuple(
        ReportTarget(
            id=row.id,
            kind=row.kind,
            value=row.normalized_value,
            scope_status=row.scope_status,
            classification_reason=row.classification_reason,
            scope_revision=row.scope_revision,
        )
        for row in rows
    )


from collections import defaultdict

from .models import (
    BaselineExecutionRequest,
    ExecutionAttempt,
    ScannerEvidence,
    ResultProcessingOutcome,
    TestingRecommendationDecision,
    RecommendationReviewEvent,
)
from .recommended_test_queue import RecommendedTestJob
from .recommended_normalization_models import RecommendedProcessingOutcome
from .recommended_testing_reads import output_verified
from .report_schemas import (
    ReportExecution,
    ReportRecommendationDecision,
    ReportLimitation,
)


def collect_executions(db, assessment_id, targets):
    """Collect baseline and recommended execution records."""

    target_values = {target.id: target.value for target in targets}

    requests = db.scalars(
        select(BaselineExecutionRequest)
        .where(BaselineExecutionRequest.assessment_id == assessment_id)
        .order_by(BaselineExecutionRequest.created_at,
                  BaselineExecutionRequest.id)
    ).all()

    attempts = db.scalars(
        select(ExecutionAttempt)
        .where(ExecutionAttempt.assessment_id == assessment_id)
        .order_by(ExecutionAttempt.attempt_number)
    ).all()

    attempts_by_request = defaultdict(list)

    for attempt in attempts:
        attempts_by_request[attempt.request_id].append(attempt)

    evidence_rows = db.execute(
        select(
            ScannerEvidence.request_id,
            ScannerEvidence.is_partial,
        ).where(ScannerEvidence.assessment_id == assessment_id)
    ).all()

    processing_rows = db.execute(
        select(
            ResultProcessingOutcome.request_id,
            ResultProcessingOutcome.is_partial,
        ).where(
            ResultProcessingOutcome.assessment_id == assessment_id
        )
    ).all()

    partial_by_request = defaultdict(list)

    for request_id, is_partial in evidence_rows + processing_rows:
        partial_by_request[request_id].append(is_partial)

    executions = []

    for request in requests:
        history = attempts_by_request[request.id]
        latest = history[-1] if history else None
        partial_flags = partial_by_request[request.id]

        if request.target_id not in target_values:
            raise HTTPException(409, detail="Invalid execution target.")

        executions.append(ReportExecution(
            id=request.id,
            workflow="baseline",
            target_id=request.target_id,
            target=target_values[request.target_id],
            tool=request.tool,
            activity=request.activity,
            profile_id=request.profile_id,
            profile_version=str(request.profile_version),
            status=request.status,
            started_at=latest.started_at if latest else None,
            finished_at=latest.finished_at if latest else None,
            reason_code=latest.reason_code if latest else None,
            is_partial=any(partial_flags) if partial_flags else None,
            attempt_count=len(history),
        ))

    jobs = db.execute(
        select(
            RecommendedTestJob.id,
            RecommendedTestJob.target_id,
            RecommendedTestJob.tool,
            RecommendedTestJob.profile_id,
            RecommendedTestJob.profile_version,
            RecommendedTestJob.status,
            RecommendedTestJob.started_at,
            RecommendedTestJob.finished_at,
            RecommendedTestJob.failure_reason,
            RecommendedTestJob.output_partial,
        )
        .where(RecommendedTestJob.assessment_id == assessment_id)
        .order_by(RecommendedTestJob.created_at,
                  RecommendedTestJob.id)
    ).all()

    for job in jobs:
        if job.target_id not in target_values:
            raise HTTPException(409, detail="Invalid execution target.")

        executions.append(ReportExecution(
            id=job.id,
            workflow="recommended",
            target_id=job.target_id,
            target=target_values[job.target_id],
            tool=job.tool,
            activity=f"Recommended {job.tool} test",
            profile_id=job.profile_id,
            profile_version=str(job.profile_version),
            status=job.status,
            started_at=job.started_at,
            finished_at=job.finished_at,
            reason_code=job.failure_reason,
            is_partial=job.output_partial,
            attempt_count=int(job.started_at is not None),
        ))

    return tuple(executions)


def collect_recommendation_decisions(db, assessment_id):
    """Collect recorded decisions and latest review outcomes."""

    decisions = db.scalars(
        select(TestingRecommendationDecision)
        .where(
            TestingRecommendationDecision.assessment_id == assessment_id
        )
        .order_by(TestingRecommendationDecision.recommendation_id)
    ).all()

    events = db.execute(
        select(
            RecommendationReviewEvent.recommendation_id,
            RecommendationReviewEvent.outcome,
        )
        .where(
            RecommendationReviewEvent.assessment_id == assessment_id
        )
        .order_by(RecommendationReviewEvent.revision)
    ).all()

    outcomes = {
        event.recommendation_id: event.outcome
        for event in events
    }

    return tuple(
        ReportRecommendationDecision(
            recommendation_id=decision.recommendation_id,
            decision=decision.decision,
            review_outcome=outcomes.get(decision.recommendation_id),
            decided_at=decision.decided_at,
        )
        for decision in decisions
    )


def collect_limitations(db, assessment_id, targets, executions):
    """Identify limitations supported by recorded assessment data."""

    limitations = []

    for target in targets:
        if target.scope_status != "in_scope":
            limitations.append(ReportLimitation(
                code="target_not_in_scope",
                description=(
                    f"Target {target.value} was classified as "
                    f"{target.scope_status}."
                ),
                target_id=target.id,
            ))

    for execution in executions:
        if execution.status != "Completed":
            limitations.append(ReportLimitation(
                code="execution_not_completed",
                description=(
                    f"{execution.activity} recorded status "
                    f"{execution.status}."
                ),
                target_id=execution.target_id,
                execution_id=execution.id,
            ))

        if execution.is_partial is True:
            limitations.append(ReportLimitation(
                code="partial_execution_results",
                description=(
                    f"{execution.activity} contains partial results."
                ),
                target_id=execution.target_id,
                execution_id=execution.id,
            ))

        if execution.status == "Completed" and execution.is_partial is None:
            limitations.append(ReportLimitation(
                code="unknown_result_completeness",
                description=(
                    f"Result completeness for {execution.activity} "
                    "could not be established from recorded indicators."
                ),
                target_id=execution.target_id,
                execution_id=execution.id,
            ))

    verified_jobs = set(db.scalars(
        select(RecommendedTestJob.id)
        .where(
            RecommendedTestJob.assessment_id == assessment_id,
            RecommendedTestJob.status == "Completed",
            RecommendedTestJob.termination_verified.is_(True),
            RecommendedTestJob.output_partial.is_(False),
            output_verified(),
        )
    ).all())

    processed_jobs = set(db.scalars(
        select(RecommendedProcessingOutcome.job_id)
        .join(
            RecommendedTestJob,
            RecommendedTestJob.id == RecommendedProcessingOutcome.job_id,
        )
        .where(
            RecommendedProcessingOutcome.assessment_id == assessment_id,
            RecommendedTestJob.assessment_id == assessment_id,
            RecommendedProcessingOutcome.status == "Succeeded",
            RecommendedProcessingOutcome.output_digest ==
            RecommendedTestJob.output_digest,
        )
    ).all())

    for execution in executions:
        if execution.workflow != "recommended":
            continue

        if execution.status != "Completed":
            continue

        if execution.id not in verified_jobs:
            limitations.append(ReportLimitation(
                code="unverified_recommended_output",
                description="Recommended test output could not be verified.",
                target_id=execution.target_id,
                execution_id=execution.id,
            ))
        elif execution.id not in processed_jobs:
            limitations.append(ReportLimitation(
                code="missing_recommended_processing",
                description="Verified output has no successful processing record.",
                target_id=execution.target_id,
                execution_id=execution.id,
            ))

    limitations.append(ReportLimitation(
        code="assessment_coverage",
        description=(
            "The report reflects recorded tests and findings within "
            "the authorized assessment scope. Absence of a finding "
            "does not establish absence of vulnerabilities."
        ),
    ))

    return tuple(limitations)


from datetime import datetime, timezone
import json

from sqlalchemy import and_
from sqlalchemy.orm import defer

from .models import SecurityObservation
from .findings_models import (
    FindingObservation,
    FindingRecommendedObservation,
)
from .recommended_normalization_models import RecommendedObservation
from .report_schemas import (
    ReportEvidence,
    ReportFinding,
    ReportSnapshot,
)


def collect_findings(db, assessment_id):
    """Collect consolidated findings and verified evidence links."""

    findings = db.scalars(
        select(ConsolidatedFinding)
        .where(
            ConsolidatedFinding.assessment_id == assessment_id
        )
    ).all()

    evidence_by_finding = defaultdict(list)

    baseline_links = db.execute(
        select(
            FindingObservation.finding_id,
            SecurityObservation,
            ScannerEvidence.tool,
            ScannerEvidence.content_hash,
        )
        .join(
            SecurityObservation,
            SecurityObservation.id ==
            FindingObservation.observation_id,
        )
        .join(
            ScannerEvidence,
            ScannerEvidence.id == SecurityObservation.evidence_id,
        )
        .join(
            ResultProcessingOutcome,
            ResultProcessingOutcome.id ==
            SecurityObservation.processing_id,
        )
        .join(
            BaselineExecutionRequest,
            BaselineExecutionRequest.id ==
            SecurityObservation.request_id,
        )
        .where(
            FindingObservation.assessment_id == assessment_id,
            SecurityObservation.assessment_id == assessment_id,
            ScannerEvidence.assessment_id == assessment_id,
            ResultProcessingOutcome.assessment_id == assessment_id,
            BaselineExecutionRequest.assessment_id == assessment_id,
            BaselineExecutionRequest.status == "Completed",
            ResultProcessingOutcome.status == "Succeeded",
            ResultProcessingOutcome.is_partial.is_(False),
            SecurityObservation.is_partial.is_(False),
            ScannerEvidence.is_partial.is_(False),
        )
    ).all()

    for finding_id, observation, tool, digest in baseline_links:
        evidence_by_finding[finding_id].append(
            ReportEvidence(
                observation_id=observation.id,
                workflow="baseline",
                observation_type=observation.observation_type,
                source=tool,
                description=json.dumps(
                    observation.data,
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                collected_at=observation.collected_at,
                evidence_digest=digest,
            )
        )

    recommended_links = db.execute(
        select(
            FindingRecommendedObservation.finding_id,
            RecommendedObservation,
            RecommendedTestJob.tool,
            RecommendedTestJob.output_digest,
        )
        .join(
            RecommendedObservation,
            RecommendedObservation.id ==
            FindingRecommendedObservation.observation_id,
        )
        .join(
            RecommendedProcessingOutcome,
            RecommendedProcessingOutcome.id ==
            RecommendedObservation.processing_id,
        )
        .join(
            RecommendedTestJob,
            RecommendedTestJob.id ==
            RecommendedObservation.job_id,
        )
        .where(
            FindingRecommendedObservation.assessment_id == assessment_id,
            RecommendedObservation.assessment_id == assessment_id,
            RecommendedProcessingOutcome.assessment_id == assessment_id,
            RecommendedTestJob.assessment_id == assessment_id,
            RecommendedTestJob.status == "Completed",
            RecommendedTestJob.termination_verified.is_(True),
            RecommendedTestJob.output_partial.is_(False),
            RecommendedObservation.is_partial.is_(False),
            RecommendedProcessingOutcome.status == "Succeeded",
            RecommendedProcessingOutcome.output_digest ==
            RecommendedTestJob.output_digest,
            output_verified(),
        )
    ).all()

    for finding_id, observation, tool, digest in recommended_links:
        evidence_by_finding[finding_id].append(
            ReportEvidence(
                observation_id=observation.id,
                workflow="recommended",
                observation_type=observation.observation_type,
                source=tool,
                description=json.dumps(
                    observation.data,
                    ensure_ascii=False,
                    sort_keys=True,
                ),
                collected_at=observation.collected_at,
                evidence_digest=digest,
            )
        )

    expected_links = {
        (finding_id, "baseline", observation_id)
        for finding_id, observation_id in db.execute(
            select(
                FindingObservation.finding_id,
                FindingObservation.observation_id,
            ).where(
                FindingObservation.assessment_id == assessment_id
            )
        ).all()
    }

    expected_links.update(
        (finding_id, "recommended", observation_id)
        for finding_id, observation_id in db.execute(
            select(
                FindingRecommendedObservation.finding_id,
                FindingRecommendedObservation.observation_id,
            ).where(
                FindingRecommendedObservation.assessment_id == assessment_id
            )
        ).all()
    )

    verified_links = {
        (finding_id, evidence.workflow, evidence.observation_id)
        for finding_id, entries in evidence_by_finding.items()
        for evidence in entries
    }

    if expected_links != verified_links:
        raise HTTPException(
            409,
            detail="Finding evidence integrity could not be verified.",
        )

    severity_order = {
        "Critical": 0,
        "High": 1,
        "Medium": 2,
        "Low": 3,
        "Informational": 4,
        "Unclassified": 5,
    }

    findings.sort(
        key=lambda finding: (
            severity_order[finding.severity],
            finding.title,
            str(finding.id),
        )
    )

    result = []

    for finding in findings:
        evidence = evidence_by_finding[finding.id]

        if not evidence:
            raise HTTPException(
                409,
                detail="A finding has no verified supporting evidence.",
            )

        evidence.sort(
            key=lambda item: (
                item.collected_at,
                str(item.observation_id),
            )
        )

        from .finding_views import effective
        overlay = effective(db, finding)
        from .finding_views import view
        from .scanner_text import readable
        metadata = view(db, finding)
        result.append(ReportFinding(
            id=finding.id,
            title=finding.title,
            severity=overlay["severity"],
            affected_target=finding.affected_target,
            source=finding.source,
            source_test=finding.source_test,
            description=readable(finding.description),
            impact=overlay["impact"],
            security_control=finding.security_control,
            observed_condition=finding.observed_condition,
            detected_issue=finding.detected_issue,
            remediation=readable(overlay["remediation"]),
            classifications=tuple(metadata["classifications"]),
            severity_reason=metadata["severity_reason"],
            review_status=metadata["review_status"],
            created_at=finding.created_at,
            evidence=tuple(evidence),
        ))

    return tuple(result)



from .report_schemas import (
    ReportDiscoveredHost,
    ReportDiscoveredService,
)


def collect_discovery_results(db, assessment_id):
    """Collect complete, authorized Nmap discovery observations."""

    observations = db.scalars(
        select(SecurityObservation)
        .join(
            ResultProcessingOutcome,
            ResultProcessingOutcome.id == SecurityObservation.processing_id,
        )
        .join(
            ScannerEvidence,
            ScannerEvidence.id == SecurityObservation.evidence_id,
        )
        .join(
            BaselineExecutionRequest,
            BaselineExecutionRequest.id == SecurityObservation.request_id,
        )
        .join(
            AssessmentTarget,
            AssessmentTarget.id == SecurityObservation.target_id,
        )
        .where(
            SecurityObservation.assessment_id == assessment_id,
            ResultProcessingOutcome.assessment_id == assessment_id,
            ScannerEvidence.assessment_id == assessment_id,
            BaselineExecutionRequest.assessment_id == assessment_id,
            AssessmentTarget.assessment_id == assessment_id,
            AssessmentTarget.scope_status == "in_scope",
            SecurityObservation.observation_type.in_(
                ("host_discovery", "service_discovery")
            ),
            SecurityObservation.is_partial.is_(False),
            ResultProcessingOutcome.is_partial.is_(False),
            ScannerEvidence.is_partial.is_(False),
            ResultProcessingOutcome.status == "Succeeded",
            BaselineExecutionRequest.status == "Completed",
        )
        .order_by(
            SecurityObservation.collected_at,
            SecurityObservation.id,
        )
    ).all()

    hosts = {}
    services = {}

    for observation in observations:
        data = observation.data

        if not isinstance(data, dict):
            continue

        address = data.get("address")

        if not isinstance(address, str) or not address:
            continue

        if observation.observation_type == "host_discovery":
            status = data.get("status")

            if status not in ("up", "down"):
                continue

            host = ReportDiscoveredHost(
                target_id=observation.target_id,
                address=address,
                status=status,
            )

            hosts[(observation.target_id, address)] = host

        elif observation.observation_type == "service_discovery":
            port = data.get("port")
            protocol = data.get("transport")
            service = data.get("service")

            if (
                type(port) is not int
                or not 1 <= port <= 65535
                or protocol != "tcp"
                or data.get("state") != "open"
                or not isinstance(service, str)
                or not service
            ):
                continue

            discovered = ReportDiscoveredService(
                target_id=observation.target_id,
                address=address,
                port=port,
                protocol=protocol,
                state="open",
                service=service,
                version=data.get("version"),
            )

            services[
                (observation.target_id, address, port, protocol)
            ] = discovered

    return (
        tuple(sorted(
            hosts.values(),
            key=lambda item: (item.address, str(item.target_id)),
        )),
        tuple(sorted(
            services.values(),
            key=lambda item: (
                item.address,
                item.port,
                item.protocol,
                str(item.target_id),
            ),
        )),
    )


def collect_report_snapshot(db, assessment_id, user):
    """Assemble a unified immutable report snapshot.

    The caller must establish a consistent database transaction
    before invoking this function.
    """

    assessment, completion = verify_report_eligibility(
        db, assessment_id, user
    )

    assessment_data = collect_assessment(
        db, assessment, completion
    )

    scope = collect_scope(db, assessment_id)
    targets = collect_targets(db, assessment_id)

    executions = collect_executions(
        db, assessment_id, targets
    )

    findings = collect_findings(db, assessment_id)

    decisions = collect_recommendation_decisions(
        db, assessment_id
    )

    limitations = collect_limitations(
        db, assessment_id, targets, executions
    )

    discovered_hosts, discovered_services = collect_discovery_results(db, assessment_id)

    return ReportSnapshot(
        discovered_hosts=discovered_hosts,
        discovered_services=discovered_services,
        assessment=assessment_data,
        generated_at=datetime.now(timezone.utc),
        generated_by=user.username,
        scope=scope,
        targets=targets,
        executions=executions,
        findings=findings,
        recommendation_decisions=decisions,
        limitations=limitations,
        completion=completion,
    )
