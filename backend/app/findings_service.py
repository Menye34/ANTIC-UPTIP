"""One candidate identity set for completion and consolidated findings."""
from sqlalchemy import select
from .findings_pipeline import candidates, consolidate
from .findings_models import ConsolidatedFinding


def candidate_keys(db, assessment_id):
    from .models import Assessment
    # A completed receipt is immutable history. A new pipeline version must not
    # silently reinterpret an assessment that has already completed testing.
    if db.scalar(select(Assessment.status).where(Assessment.id == assessment_id)) == 'Finding Review':
        return set(db.scalars(select(ConsolidatedFinding.identity_key).where(
            ConsolidatedFinding.assessment_id == assessment_id)).all())
    return {r['key'] for r in candidates(db, assessment_id)}


def candidate_count(db, assessment_id):
    return len(candidate_keys(db, assessment_id))


def consolidate_findings(db, assessment_id):
    return consolidate(db, assessment_id)
