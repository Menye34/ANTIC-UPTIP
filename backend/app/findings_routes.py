"""Assessment-scoped read-only F-01 overview. No result generation on GET."""
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, case
from sqlalchemy.orm import Session
from .assessment_routes import accessible, analyst
from .database import get_db
from .models import Assessment, User
from .findings_models import ConsolidatedFinding

router = APIRouter(prefix='/api/v1/assessments/{assessment_id}/findings')


class FindingSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    title: str
    severity: str
    affected_target: str
    source: str
    sources: list[str] = []
    review_status: str = 'Needs Review'
    revision: int = 0


class FindingDetail(FindingSummary):
    source_test: str
    description: str
    impact: str
    security_control: str
    observed_condition: str
    detected_issue: str
    remediation: str
    classifications: list[dict] = []
    evidence: list[dict] = []
    severity_reason: str = ''
    analyst_notes: str = ''
    classification_conflict: bool = False
    validation_status: str = 'Unverified'


class FindingsOverview(BaseModel):
    assessment_id: UUID
    lifecycle_status: str
    total: int
    counts: dict[str, int]
    findings: list[FindingSummary]


@router.get('', response_model=FindingsOverview)
def findings_overview(assessment_id: UUID, user: User = Depends(analyst),
                      db: Session = Depends(get_db)):
    assessment = db.scalar(select(Assessment).where(Assessment.id == assessment_id, accessible(user)))
    if assessment is None:
        raise HTTPException(404)
    findings = db.scalars(select(ConsolidatedFinding)
        .where(ConsolidatedFinding.assessment_id == assessment_id)
        .order_by(case((ConsolidatedFinding.severity == 'Critical', 0),
                       (ConsolidatedFinding.severity == 'High', 1),
                       (ConsolidatedFinding.severity == 'Medium', 2),
                       else_=3), ConsolidatedFinding.created_at, ConsolidatedFinding.id)).all()
    from .finding_views import view
    from .finding_adapters import SEVERITIES
    rows = [view(db, f) for f in findings]
    rows.sort(key=lambda f: (SEVERITIES.index(f['severity']), f['title'], str(f['id'])))
    return FindingsOverview(assessment_id=assessment_id, lifecycle_status=assessment.status,
        total=len(rows), counts={level: sum(f['severity'] == level for f in rows) for level in SEVERITIES},
        findings=[FindingSummary.model_validate(f) for f in rows])


@router.get('/{finding_id}', response_model=FindingDetail)
def finding_detail(assessment_id: UUID, finding_id: UUID,
                   user: User = Depends(analyst), db: Session = Depends(get_db)):
    assessment = db.scalar(select(Assessment.id).where(
        Assessment.id == assessment_id, accessible(user)))
    if assessment is None:
        raise HTTPException(404)
    finding = db.scalar(select(ConsolidatedFinding).where(
        ConsolidatedFinding.id == finding_id,
        ConsolidatedFinding.assessment_id == assessment_id))
    if finding is None:
        raise HTTPException(404)
    from .finding_views import view
    return FindingDetail.model_validate(view(db, finding))


class FindingEdit(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    expected_revision: int = Field(ge=0)
    severity: str = Field(max_length=16)
    impact: str = Field(min_length=1, max_length=10000)
    remediation: str = Field(min_length=1, max_length=10000)
    analyst_notes: str = Field(max_length=10000)
    reason: str = Field(max_length=2000)


@router.patch('/{finding_id}', response_model=FindingDetail)
def edit_finding(assessment_id: UUID, finding_id: UUID, body: FindingEdit, request: Request,
                 user: User = Depends(analyst), db: Session = Depends(get_db)):
    from .testing_completion_routes import csrf_guard
    from .findings_models import FindingRevision
    from .finding_views import effective, validate_edit, view, EDIT_FIELDS
    csrf_guard(request, user, db)
    assessment = db.scalar(select(Assessment).where(Assessment.id == assessment_id, accessible(user)).with_for_update())
    if assessment is None:
        raise HTTPException(404)
    if assessment.creator_id != user.id:
        raise HTTPException(403)
    if assessment.status != 'Finding Review':
        raise HTTPException(409, detail='Finding editing requires Finding Review.')
    finding = db.scalar(select(ConsolidatedFinding).where(ConsolidatedFinding.id == finding_id,
        ConsolidatedFinding.assessment_id == assessment_id))
    if finding is None:
        raise HTTPException(404)
    current = effective(db, finding)
    if current['revision'] != body.expected_revision:
        raise HTTPException(409, detail='Finding changed. Reload before editing.')
    values = {key: getattr(body, key).strip() for key in EDIT_FIELDS}
    try:
        validate_edit(current, values, body.reason)
    except ValueError as exc:
        raise HTTPException(422, detail=str(exc)) from None
    if any(current[k] != values[k] for k in EDIT_FIELDS):
        values['review_status'] = ('Needs Review' if values['severity'] == 'Unclassified' else
            'Reviewed' if values['severity'] != current['severity'] else current['review_status'])
        db.add(FindingRevision(finding_id=finding.id, assessment_id=assessment_id, actor_id=user.id,
            revision=current['revision'] + 1, before={k: current[k] for k in EDIT_FIELDS}, after=values,
            reason=body.reason.strip()))
        db.flush()
    result = view(db, finding)
    db.commit()
    return FindingDetail.model_validate(result)
