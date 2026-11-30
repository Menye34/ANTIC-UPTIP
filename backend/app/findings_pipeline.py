"""Shared trusted-candidate pipeline and exact correlation across adapters."""
from collections import defaultdict
from ipaddress import ip_address
from urllib.parse import urlsplit
from sqlalchemy import select, and_
from .finding_adapters import ADAPTERS, SEVERITIES, VERSION, adapter_for, digest
from .findings_models import ConsolidatedFinding, FindingRecommendedObservation
from .recommended_normalization_models import RecommendedObservation as Observation, RecommendedProcessingOutcome as Processing
from .recommended_test_queue import RecommendedTestJob as Job
from .recommended_testing_reads import output_verified
from .nikto_findings_processing import matches_authorized_endpoint


def endpoint(data, plan):
    if not matches_authorized_endpoint(type('Observation', (), {'data': data})(), plan):
        return None
    address = ip_address(plan['target'])
    host = f'[{address}]' if address.version == 6 else str(address)
    path = data.get('path', '/')
    if (not isinstance(path, str) or not path.startswith('/') or path.startswith('//')
            or any(c.isspace() or ord(c) < 32 or c in '\\#' for c in path)):
        return None
    value = f"{plan['scheme']}://{host}:{plan['port']}{path}"
    if 'url' in data:
        try:
            url = urlsplit(data['url'])
            if (url.scheme != plan['scheme'] or url.hostname != str(address)
                    or (url.port or (443 if url.scheme == 'https' else 80)) != plan['port']
                    or url.path not in ('', '/') or url.query or url.fragment or url.username or url.password):
                return None
        except (ValueError, TypeError):
            return None
    return value if len(value) <= 1024 else None


def convert(observation, job, processing, adapters=ADAPTERS):
    if observation.is_partial or not isinstance(observation.data, dict):
        return None
    adapter = adapter_for(job, processing, observation, adapters)
    if adapter is None or (adapter.validate_plan is not None and not adapter.validate_plan(job.execution_plan)):
        return None
    if getattr(job, 'profile_version', job.execution_plan.get('profile_version')) != job.execution_plan.get('profile_version'):
        return None
    bound = endpoint(observation.data, job.execution_plan)
    if bound is None:
        return None
    fields = adapter.convert(observation.data)
    if fields is None or fields.get('severity') not in SEVERITIES:
        return None
    required = ('issue_key', 'title', 'description', 'impact', 'remediation', 'security_control', 'observed_condition', 'detected_issue')
    if any(not isinstance(fields.get(k), str) or not fields[k].strip() for k in required):
        return None
    key = digest({'assessment': str(observation.assessment_id), 'target': str(observation.target_id),
                  'issue_key': fields['issue_key'], 'endpoint': bound})
    return {'key': key, 'observation': observation, 'job': job, 'tool': job.tool, 'workflow': 'recommended',
            'fields': {**fields, 'affected_target': bound}, 'source_test': adapter.test_name or job.profile_id,
            'reported_severity': fields.get('reported_severity'), 'confidence': fields.get('confidence')}


def trusted_recommended(db, assessment_id, *, finding_id=None):
    query = select(Observation, Job, Processing).select_from(Observation).join(Processing, and_(
        Processing.id == Observation.processing_id, Processing.job_id == Observation.job_id,
        Processing.assessment_id == Observation.assessment_id, Processing.target_id == Observation.target_id
    )).join(Job, and_(Job.id == Observation.job_id, Job.assessment_id == Observation.assessment_id,
                       Job.target_id == Observation.target_id)).where(
        Observation.assessment_id == assessment_id, Observation.is_partial.is_(False),
        Processing.status == 'Succeeded', Processing.output_digest == Job.output_digest,
        Job.status == 'Completed', Job.termination_verified.is_(True), Job.output_partial.is_(False), output_verified())
    if finding_id is not None:
        query = query.where(select(FindingRecommendedObservation.observation_id).where(
            FindingRecommendedObservation.finding_id == finding_id,
            FindingRecommendedObservation.assessment_id == assessment_id,
            FindingRecommendedObservation.observation_id == Observation.id).exists())
    return db.execute(query.order_by(Observation.collected_at, Observation.id)).all()


def recommended_candidates(db, assessment_id, *, finding_id=None):
    for obs, job, processing in trusted_recommended(db, assessment_id, finding_id=finding_id):
        candidate = convert(obs, job, processing)
        if candidate:
            yield candidate


def candidates(db, assessment_id, *, finding_id=None):
    from .findings_processing import candidates as baseline
    for obs, evidence, request, key, fields in baseline(db, assessment_id, finding_id=finding_id):
        yield {'key': key, 'observation': obs, 'evidence': evidence, 'tool': evidence.tool,
               'workflow': 'baseline', 'fields': fields, 'source_test': request.activity,
               'reported_severity': fields['severity'], 'confidence': None}
    yield from recommended_candidates(db, assessment_id, finding_id=finding_id)


def groups(items):
    result = defaultdict(list)
    for item in items:
        result[item['key']].append(item)
    return dict(result)


def classification(items):
    reported = {r['reported_severity'] for r in items if r.get('reported_severity') in SEVERITIES[:-1]}
    severity = min(reported, key=SEVERITIES.index) if reported else 'Unclassified'
    conflict = len(reported) > 1
    review = severity == 'Unclassified' or conflict or any(r.get('confidence') == 1 for r in items)
    return {'severity': severity, 'review_status': 'Needs Review' if review else 'Not Required',
            'severity_reason': ('Reported severities conflict; highest reported severity retained pending review.' if conflict
                else 'No scanner severity was provided. Analyst classification is required.' if not reported
                else 'Scanner-reported severity retained; this does not verify exploitability.'),
            'classification_conflict': conflict, 'rule_version': VERSION}


def consolidate(db, assessment_id):
    from .findings_models import FindingObservation
    created = 0
    for key, items in groups(candidates(db, assessment_id)).items():
        finding = db.scalar(select(ConsolidatedFinding).where(ConsolidatedFinding.assessment_id == assessment_id,
                                                              ConsolidatedFinding.identity_key == key))
        if finding is None:
            fields = items[0]['fields']
            meta = classification(items)
            values = {k: fields[k] for k in ('title', 'affected_target', 'description', 'impact', 'remediation',
                                             'security_control', 'observed_condition', 'detected_issue')}
            finding = ConsolidatedFinding(assessment_id=assessment_id, identity_key=key, rule_version=VERSION,
                source=(', '.join(sorted({r['tool'] for r in items})) if len(', '.join(sorted({r['tool'] for r in items}))) <= 160 else 'Multiple tools'), source_test=items[0]['source_test'],
                severity=meta['severity'], classification=meta, **values)
            db.add(finding); db.flush(); created += 1
        # Source records and previously consolidated records are never overwritten.
        for item in items:
            model = FindingObservation if item['workflow'] == 'baseline' else FindingRecommendedObservation
            obs = item['observation']
            if db.scalar(select(model).where(model.observation_id == obs.id)) is None:
                db.add(model(finding_id=finding.id, observation_id=obs.id, assessment_id=assessment_id,
                             match_reason='exact_issue_target'))
    db.flush()
    return created
