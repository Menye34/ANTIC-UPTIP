"""Real SQL/API with explicitly marked disposable PostgreSQL; synthetic output only."""
from datetime import datetime, timezone
from hashlib import sha256
from uuid import UUID, uuid4
import pytest
from sqlalchemy import select, text
from test_zap_integration import zap_recommendation, plan, encoded, receipt
from test_automatic_service_start import automatic
from test_scheduling_start import prepared


@pytest.fixture
def merged(client, db, zap_recommendation):
    from app.models import Assessment, AssessmentTarget
    from app.recommended_test_queue import RecommendedTestJob
    from app.recommended_normalization import process_job
    path, headers, _ = zap_recommendation
    aid = UUID(path.rsplit('/', 1)[1])
    assessment = db.get(Assessment, aid)
    target = db.scalar(select(AssessmentTarget).where(AssessmentTarget.assessment_id == aid))
    observations = client.get(path + '/testing/recommendations').json()['recommendations']
    for row in observations:
        body = {'recommendation_id': row['id'], 'decision': 'Reviewed', 'review_outcome': 'Accepted'}
        assert client.post(path + '/testing/completion/decisions', headers=headers, json=body).status_code == 200
    for tool in ('Nikto', 'OWASP ZAP'):
        row = next(r for r in observations if r['suggested_tool'] == tool)
        from app.nikto_profile import plan as nikto_plan
        value = plan() if tool == 'OWASP ZAP' else nikto_plan(plan()['target'], plan()['port'], plan()['scheme'])
        content = encoded() if tool == 'OWASP ZAP' else b'+ /: Suggested security header missing: content-security-policy.\n+ /./: Directory indexing found.\n'
        stderr = receipt(content) if tool == 'OWASP ZAP' else b''
        job = RecommendedTestJob(id=uuid4(), assessment_id=aid, target_id=target.id, actor_id=assessment.creator_id,
            recommendation_id=row['id'], tool=tool, profile_id='zap-http-passive' if tool == 'OWASP ZAP' else 'nikto-http-service-restricted',
            profile_version=1, scope_revision=assessment.scope_revision, execution_plan=value, status='Queued')
        db.add(job); db.flush()
        job.status = 'Completed'; job.stdout = content; job.stderr = stderr
        job.output_digest = sha256(content + b'\x00' + stderr).hexdigest()
        job.termination_verified = True; job.output_partial = False; job.finished_at = datetime.now(timezone.utc)
        db.flush()
        assert process_job(db, job.id).status == 'Succeeded'
    db.commit()
    return path, headers, aid


def complete(client, path, headers):
    review = client.get(path + '/testing/completion')
    assert review.status_code == 200, review.text
    assert review.json()['ready'], review.text
    result = client.post(path + '/testing/completion', headers=headers,
        json={'snapshot_digest': review.json()['snapshot_digest'], 'confirmed': True})
    assert result.status_code == 200, result.text
    return result


def test_two_tools_one_header_plus_unclassified_directory_have_consistent_counts(client, db, merged):
    path, headers, aid = merged
    summary = client.get(path + '/testing/completion').json()['summary']
    assert summary['candidate_findings'] == 2
    assert summary['findings_needing_review'] == 1
    assert summary['recorded_observations'] >= 4
    result = complete(client, path, headers)
    listing = client.get(path + '/findings').json()
    assert listing['total'] == 2
    assert listing['counts']['Medium'] == 1 and listing['counts']['Unclassified'] == 1
    csp = next(f for f in listing['findings'] if f['severity'] == 'Medium')
    assert set(csp['sources']) == {'Nikto', 'OWASP ZAP'}
    detail = client.get(path + '/findings/' + csp['id']).json()
    assert len(detail['evidence']) == 2 and len(detail['classifications']) == 2
    assert next(c for c in detail['classifications'] if c['source'] == 'Nikto')['reported_severity'] is None
    for evidence in detail['evidence']:
        output = client.get(evidence['original_output_url'])
        assert output.status_code == 200, output.text
        assert output.json()['partial'] is False
    from app.findings_pipeline import consolidate
    assert consolidate(db, aid) == 0
    assert client.get(path + '/testing/completion').json()['completion']['snapshot'] == result.json()['completion']['snapshot']


def test_edits_are_append_only_scoped_csrf_protected_and_audited(client, db, merged):
    from app.findings_models import ConsolidatedFinding, FindingRevision
    from app.finding_ai_context import retrieve_context
    from app.models import Assessment, User
    path, headers, aid = merged
    complete(client, path, headers)
    row = next(f for f in client.get(path + '/findings').json()['findings'] if f['severity'] == 'Medium')
    url = path + '/findings/' + row['id']
    payload = {'expected_revision': 0, 'severity': 'High', 'impact': 'Contextual impact',
               'remediation': 'Review and configure CSP', 'analyst_notes': 'Validated header absence', 'reason': ''}
    assert client.patch(url, json=payload).status_code == 403
    assert client.patch(url, headers=headers, json=payload).status_code == 422
    payload['reason'] = 'Context increases impact'
    result = client.patch(url, headers=headers, json=payload)
    assert result.status_code == 200, result.text
    assert result.json()['severity'] == 'High' and result.json()['revision'] == 1
    assert client.get(url).json()['analyst_notes'] == payload['analyst_notes']
    assert client.patch(url, headers=headers, json=payload).status_code == 409
    assert db.get(ConsolidatedFinding, UUID(row['id'])).severity == 'Medium'
    revision = db.scalar(select(FindingRevision).where(FindingRevision.finding_id == UUID(row['id'])))
    assert revision.before['severity'] == 'Medium' and revision.after['severity'] == 'High'
    user = db.get(User, db.get(Assessment, aid).creator_id)
    context = retrieve_context(db, aid, UUID(row['id']), user)
    assert {e['source'] for e in context['evidence']} == {'Nikto', 'OWASP ZAP'}
    assert context['finding']['severity'] == 'High'
    from app.audit_service import load_finding_revisions
    assert any(e.actor_id == user.id for e in load_finding_revisions(db, user))
    with pytest.raises(Exception, match='append only'):
        with db.begin_nested():
            db.execute(text('UPDATE finding_revisions SET reason = :reason WHERE id = :id'), {'reason': 'tamper', 'id': revision.id})
    assert client.get(path + '/findings/' + str(uuid4())).status_code == 404


def test_runtime_has_insert_read_only_revision_permissions(db):
    row = db.execute(text("SELECT has_table_privilege('uptip_runtime','finding_revisions','SELECT'), has_table_privilege('uptip_runtime','finding_revisions','INSERT'), has_table_privilege('uptip_runtime','finding_revisions','UPDATE'), has_table_privilege('uptip_runtime','finding_revisions','DELETE')")).one()
    assert tuple(row) == (True, True, False, False)


def test_notes_do_not_resolve_unclassified_findings(client, db, merged):
    path, headers, aid = merged
    complete(client, path, headers)
    row = next(f for f in client.get(path + '/findings').json()['findings'] if f['severity'] == 'Unclassified')
    url = path + '/findings/' + row['id']
    original = client.get(url).json()
    body = {key: original[key] for key in ('severity', 'impact', 'remediation')}
    body.update(expected_revision=0, analyst_notes='Still investigating', reason='')
    edited = client.patch(url, headers=headers, json=body)
    assert edited.status_code == 200, edited.text
    assert edited.json()['review_status'] == 'Needs Review'
    assert edited.json()['classifications'] == original['classifications']
    assert edited.json()['evidence'] == original['evidence']


def test_reports_include_all_sources_and_unclassified_without_rewriting_receipt(client, db, merged):
    from app.models import Assessment, User
    from app.report_data import collect_report_snapshot
    from app.report_renderers import render_report
    path, headers, aid = merged
    complete(client, path, headers)
    user = db.get(User, db.get(Assessment, aid).creator_id)
    snapshot = collect_report_snapshot(db, aid, user)
    assert len(snapshot.findings) == 2
    assert {f.severity for f in snapshot.findings} == {'Medium', 'Unclassified'}
    csp = next(f for f in snapshot.findings if f.severity == 'Medium')
    assert {e.source for e in csp.evidence} == {'Nikto', 'OWASP ZAP'}
    for format in ('HTML', 'PDF', 'DOCX'):
        report = render_report(snapshot, 'comprehensive', format)
        assert report.content


def test_shared_reads_require_verified_digest_and_assessment_links(client, db, merged, monkeypatch):
    from app import findings_pipeline as pipeline
    from sqlalchemy import false
    path, headers, aid = merged
    assert len(list(pipeline.recommended_candidates(db, aid))) == 3
    assert not list(pipeline.recommended_candidates(db, uuid4()))
    assert not list(pipeline.recommended_candidates(db, aid, finding_id=uuid4()))
    monkeypatch.setattr(pipeline, 'output_verified', lambda: false())
    assert not list(pipeline.recommended_candidates(db, aid))
