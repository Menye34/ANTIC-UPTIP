"""Read projections from verified links plus immutable analyst revisions."""
from sqlalchemy import select
from .findings_models import FindingRevision
from .findings_pipeline import candidates, classification
from .finding_adapters import SEVERITIES

EDIT_FIELDS = ('severity', 'impact', 'remediation', 'analyst_notes')


def latest_revision(db, finding):
    return db.scalar(select(FindingRevision).where(FindingRevision.finding_id == finding.id,
        FindingRevision.assessment_id == finding.assessment_id).order_by(FindingRevision.revision.desc()).limit(1))


def effective(db, finding):
    event = latest_revision(db, finding)
    return {'severity': finding.severity, 'impact': finding.impact, 'remediation': finding.remediation,
            'analyst_notes': '', 'review_status': (finding.classification or {}).get('review_status', 'Needs Review'), 'revision': 0, **(event.after if event else {}),
            'revision': event.revision if event else 0}


def view(db, finding):
    state = effective(db, finding)
    entries = list(candidates(db, finding.assessment_id, finding_id=finding.id))
    # Historical records can have legacy classifier keys; their stored provenance
    # remains available even when a new adapter would assign a different severity.
    sources = sorted({e['tool'] for e in entries}) or [finding.source]
    meta = classification(entries) if entries else {}
    meta = {**meta, **(finding.classification or {})}
    evidence = []
    reports = []
    for e in entries:
        obs = e['observation']
        original_id = obs.job_id if e['workflow'] == 'recommended' else e['evidence'].id
        reports.append({'source': e['tool'], 'reported_severity': e.get('reported_severity'), 'confidence': e.get('confidence'),
                        'observation_id': str(obs.id)})
        evidence.append({'observation_id': str(obs.id), 'evidence_id': str(original_id), 'source': e['tool'],
            'source_test': e['source_test'], 'detected_issue': e['fields']['detected_issue'],
            'content': e['fields']['observed_condition'], 'workflow': e['workflow'],
            'original_output_url': f'/api/v1/assessments/{finding.assessment_id}/testing/executions/{obs.job_id if e["workflow"] == "recommended" else obs.request_id}/evidence/{original_id}'})
    reason = meta.get('severity_reason', 'Historical classification retained. Scanner metadata may be unavailable.')
    return {**{k: getattr(finding, k) for k in ('id', 'title', 'affected_target', 'source', 'source_test', 'description',
            'security_control', 'observed_condition', 'detected_issue', 'remediation', 'severity', 'impact')},
        **state, 'sources': sources, 'classifications': reports, 'evidence': evidence,
        'review_status': state.get('review_status', meta.get('review_status', 'Needs Review')),
        'severity_reason': ('Analyst classification; original scanner classifications are preserved. ' + reason if state['severity'] != finding.severity else reason),
        'classification_conflict': meta.get('classification_conflict', False), 'validation_status': 'Unverified'}


def validate_edit(current, requested, reason):
    if requested['severity'] not in SEVERITIES:
        raise ValueError('Invalid severity')
    if requested['severity'] != current['severity'] and not reason.strip():
        raise ValueError('A reason is required when changing severity.')
    if not requested['impact'].strip():
        raise ValueError('Potential impact cannot be empty.')
    if not requested['remediation'].strip():
        raise ValueError('Remediation cannot be empty.')
