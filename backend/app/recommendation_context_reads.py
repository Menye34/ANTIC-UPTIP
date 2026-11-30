"""Read-only adapter for the planner context; no execution authority."""
from types import SimpleNamespace
from dataclasses import replace

from fastapi import HTTPException
from sqlalchemy import select

from .assessment_routes import accessible
from .findings_pipeline import trusted_recommended
from .models import (Assessment, AssessmentTarget, BaselineExecutionRequest,
                     TestingRecommendationDecision)
from .recommended_test_queue import RecommendedTestJob
from .recommendation_review_models import RecommendationReviewEvent
from .recommendation_context import (build_context, TestHistory, ReviewHistory,
                                     VerifiedRecommendationResult)
from .testing_completion_service import trusted_recommendation_observations


def recommended_reference(observation, job, processing):
    # Recommended evidence is bound to a verified job output, not a
    # ScannerEvidence row. Keep the reference namespace explicit.
    return SimpleNamespace(
        id=observation.id, assessment_id=observation.assessment_id,
        target_id=observation.target_id,
        evidence_id=f"recommended:{job.id}:{processing.output_digest}",
        observation_type=observation.observation_type,
        data=observation.data, is_partial=observation.is_partial,
        collected_at=observation.collected_at,
    )


def load_context(db, assessment_id, user):
    """Read accessible assessment evidence under the shared parent lock.

    Caller owns the transaction and must release it before AI inference.
    """
    assessment = db.scalar(select(Assessment).where(
        Assessment.id == assessment_id, accessible(user)
    ).with_for_update(read=True))
    if assessment is None:
        raise HTTPException(status_code=404)
    targets = db.scalars(select(AssessmentTarget.id).where(
        AssessmentTarget.assessment_id == assessment.id,
        AssessmentTarget.scope_status == "in_scope",
        AssessmentTarget.scope_revision == assessment.scope_revision,
    )).all()
    recommended_rows = tuple(trusted_recommended(db, assessment.id))
    context = build_context(
        assessment_id=assessment.id, scope_revision=assessment.scope_revision,
        authorized_target_ids=targets,
        baseline_observations=trusted_recommendation_observations(db, assessment.id),
        recommended_observations=(
            recommended_reference(obs, job, processing)
            for obs, job, processing in recommended_rows
        ),
    )

    tests = []
    for model in (BaselineExecutionRequest, RecommendedTestJob):
        rows = db.scalars(select(model).where(
            model.assessment_id == assessment.id,
            model.target_id.in_(targets),
        ).order_by(model.id)).all()
        for row in rows:
            tests.append(TestHistory(
                str(row.id), str(row.target_id), row.profile_id, row.status,
                getattr(row, "recommendation_id", None),
                getattr(row, "scope_revision", None),
            ))
    reviews = db.scalars(select(RecommendationReviewEvent).where(
        RecommendationReviewEvent.assessment_id == assessment.id
    ).order_by(RecommendationReviewEvent.recommendation_id,
               RecommendationReviewEvent.revision)).all()
    latest = {}
    for row in reviews:
        latest[row.recommendation_id] = ReviewHistory(
            row.recommendation_id, row.outcome, row.revision)
    decisions = db.execute(select(
        TestingRecommendationDecision.recommendation_id,
        TestingRecommendationDecision.decision,
    ).where(TestingRecommendationDecision.assessment_id == assessment.id)).all()
    allowed = {str(target) for target in targets}
    verified_results = tuple(sorted((
        VerifiedRecommendationResult(
            str(job.recommendation_id), str(job.id), str(job.target_id),
            job.profile_id, job.scope_revision, str(obs.id),
            f"recommended:{job.id}:{processing.output_digest}",
            obs.observation_type,
        )
        for obs, job, processing in recommended_rows
        if str(job.target_id) in allowed
        and job.scope_revision == assessment.scope_revision
        and job.recommendation_id
    ), key=lambda item: (item.execution_id, item.observation_id)))
    return replace(context, tests=tuple(tests),
                   verified_results=verified_results,
                   reviews=tuple(latest[key] for key in sorted(latest)),
                   decisions=tuple(sorted((key, value) for key, value in decisions)))
