"""Expanded service profile tests; synthetic XML and fake scanners only."""
from copy import deepcopy
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app import nmap_service_profile as legacy
from app import nmap_tcp_service_profile as expanded
from app.execution_results import parse_services, EvidenceStore
from app.nmap_profiles import resolve, validate_plan
from app.service_discovery_routes import ConfirmService
from app.models import (Assessment, BaselineExecutionRequest, ExecutionAttempt,
                        ServiceDiscoveryConsent, SecurityObservation)
from app.baseline_maintenance import record_tool_state
from app.execution_orchestration import ExecutionRunner
from app.nmap_adapter import ScanOutcome
from app.dispatch_verification import verify, DispatchDenied
from test_scheduling_start import prepared, get_review, confirm  # noqa: F401
from test_execution_orchestration import FakeAdapter, BorrowedFactory
from test_service_discovery import xml


def test_broad_plan_keeps_legacy_policy_and_digest_unchanged():
    original = legacy.authority()
    old_plan = legacy.plan('192.0.2.1', [80, 443])
    ports = list(range(1, 1025))
    candidate = expanded.plan('192.0.2.1', ports[::-1])
    assert candidate['ports'] == ports
    assert candidate['profile_version'] == 2 and validate_plan(candidate)
    assert not legacy.validate_plan(candidate)
    assert legacy.authority() == original
    assert legacy.plan('192.0.2.1', [80, 443]) == old_plan
    assert candidate['parameter_digest'] != old_plan['parameter_digest']
    assert resolve('service-discovery', 2).processor_version == '2'
    with pytest.raises(ValueError):
        legacy.plan('192.0.2.1', ports)


def test_expanded_policy_tampering_fails_closed(monkeypatch):
    monkeypatch.setitem(expanded.POLICY, 'max_ports', 65535)
    with pytest.raises(ValueError, match='service_policy_integrity_invalid'):
        expanded.plan('192.0.2.1', [80])


@pytest.mark.parametrize('ports', [[], [True], [0], [65536], [22, 22], ['22'],
                                 [22.0], list(range(1, 1026))])
def test_broad_profile_rejects_invalid_or_unbounded_ports(ports):
    with pytest.raises(ValueError):
        expanded.plan('192.0.2.1', ports)


@pytest.mark.parametrize('target', ['example.test', '192.0.2.0/24', '::1',
                                   '192.0.2.1;id', '192.000.2.1'])
def test_broad_profile_keeps_exact_ipv4_target_boundary(target):
    with pytest.raises(ValueError):
        expanded.plan(target, [22])


@pytest.mark.parametrize('arguments', [['--script', 'all'], ['-sU'], ['-sS'],
                                      ['-O'], ['--script-args', 'x=y']])
def test_arbitrary_scan_options_remain_rejected(arguments):
    candidate = expanded.plan('192.0.2.1', [22])
    candidate['arguments'] += arguments
    assert not validate_plan(candidate)


def test_expanded_normalization_and_http_recommendation_are_evidence_based():
    from app.recommendation_planner import plan_recommendations
    ports = list(range(1, 1025))
    content = xml([(22, 'open', 'ssh', 'probed', None),
                   (80, 'open', 'http', 'probed', None),
                   (443, 'open', 'http', 'probed', 'ssl')])
    facts = parse_services(content, '192.0.2.1', ports, profile_version=2)
    assert [f['service'] for f in facts] == ['ssh', 'http', 'https']
    target = uuid4()
    observations = [SimpleNamespace(id=uuid4(), target_id=target, evidence_id=uuid4(),
        observation_type='service_discovery', data=f, is_partial=False) for f in facts]
    suggestions = plan_recommendations(observations)
    assert len(suggestions) == 4
    assert {s['suggested_tool'] for s in suggestions} == {'Nikto','OWASP ZAP'}
    with pytest.raises(ValueError):
        parse_services(content, '192.0.2.1', ports)  # v1 has not been broadened.
    with pytest.raises(ValueError):
        parse_services(content, '192.0.2.1', [80, 443], profile_version=2)
    for state, method in [('closed', 'probed'), ('filtered', 'probed'), ('open', 'table')]:
        assert parse_services(xml([(80, state, 'http', method, None)]),
                              '192.0.2.1', ports, profile_version=2) == []


def test_expanded_xml_handles_full_port_budget():
    ports = list(range(1, 1025))
    content = xml([(p, 'open', 'ssh', 'probed', None) for p in ports])
    assert len(resolve('service-discovery', 2).observations(
        content, expanded.plan('192.0.2.1', ports))) == 1024


@pytest.mark.parametrize('content', [b'', b'<broken>', b'<!DOCTYPE a [<!ENTITY x "x">]><a/>',
    xml().replace(b'exit="success"', b'exit="error"'), xml(target='192.0.2.2')])
def test_expanded_incomplete_or_wrong_target_evidence_rejected(content):
    with pytest.raises(ValueError):
        parse_services(content, '192.0.2.1', [80, 443], profile_version=2)


def test_request_contract_keeps_legacy_default_and_explicit_version():
    data = {'target_id': uuid4(), 'ports': [80], 'confirmed': True}
    assert ConfirmService(**data).profile_version == 1
    assert ConfirmService(**data, profile_version=2).profile_version == 2
    with pytest.raises(ValueError):
        ConfirmService(**data, profile_version=True)
    with pytest.raises(ValueError):
        ConfirmService(**data, profile_version=3)


@pytest.mark.parametrize('boundary,ports,host_status,allowed', [
    ([], list(range(1, 33)), 'Completed', True),
    ([22, 443], [443], 'Completed', True),
    ([22, 443], [80], 'Completed', False),
    ([22], [22, 443], 'Completed', False),
    ([], [80], 'Queued', True),
    ([], [80], 'Failed', True),
])
def test_expanded_preparation_enforces_port_scope_without_claiming_dispatch(
        monkeypatch, boundary, ports, host_status, allowed):
    """Preparation may queue work; verify_service enforces host completion."""
    from app import models
    from app.baseline_catalog import fingerprint
    from app.service_discovery import preparation
    assessment = SimpleNamespace(id=uuid4(), creator_id=uuid4(), status='Testing', scope_revision=1)
    target = SimpleNamespace(id=uuid4(), kind='IP address', normalized_value='192.0.2.1', revision=1)
    activity = {'target_id': str(target.id), 'profile_id': 'network-discovery'}
    auth = SimpleNamespace(id=uuid4(), actor_id=assessment.creator_id, snapshot_digest='a' * 64,
        snapshot={'purpose': 'schedule_only', 'eligible_activities': [activity], 'excluded_targets': []})
    host = SimpleNamespace(id=uuid4(), assessment_id=assessment.id, target_id=target.id,
        authorization_id=auth.id, kind='IP address', profile_id='network-discovery', profile_version=2,
        tool='Nmap', activity='Network Discovery', status=host_status,
        authorized_activity={**activity, 'target_value': target.normalized_value})
    evaluation = SimpleNamespace(id=uuid4(), decision={'status': 'resolved'},
                                 fingerprint=fingerprint({'status': 'resolved'}))
    records = {models.Assessment: assessment, models.AssessmentStartAuthorization: auth,
        models.AssessmentTarget: target,
        models.BaselineToolState: SimpleNamespace(state='enabled', revision=1,
            capabilities=['ipv4-discovery', 'tcp-service-discovery']),
        models.BaselineAssignment: SimpleNamespace(evaluation_id=evaluation.id),
        models.BaselineEvaluation: evaluation}
    actor = SimpleNamespace(id=assessment.creator_id, status='active',
                            role='Security Analyst', password_change_required=False)
    class Facts:
        def get(self, model, key): return records[model]
        def execute(self, query): return SimpleNamespace(one_or_none=lambda: actor)
    monkeypatch.setattr('app.nmap_dispatch_authorization.verify_start_snapshot_integrity',
        lambda *a: SimpleNamespace(reason_code='start_snapshot_integrity_verified'))
    monkeypatch.setattr('app.nmap_dispatch_authorization.verify_current_scope_target',
        lambda *a: SimpleNamespace(reason_code='current_scope_target_binding_verified_dispatch_pending'))
    monkeypatch.setattr('app.baseline_resolution.evaluate', lambda *a: evaluation.decision)
    monkeypatch.setattr('app.scope_ports.authorized_ports', lambda *a: boundary)
    if allowed:
        result = preparation(Facts(), host, ports, profile_version=2)
        assert result['plan'] == expanded.plan(target.normalized_value, ports)
        assert result['policy'] == expanded.authority()
    else:
        with pytest.raises(DispatchDenied):
            preparation(Facts(), host, ports, profile_version=2)


@pytest.fixture
def expanded_setup(client, db, prepared, tmp_path):
    path, headers, _ = prepared
    start = confirm(client, path, headers, get_review(client, path)['start_review'])
    assert start.status_code == 201, start.text
    host = db.get(BaselineExecutionRequest, UUID(start.json()['queued_execution_ids'][0]))
    tmp_path.chmod(0o700)
    assert ExecutionRunner(BorrowedFactory(db), FakeAdapter(), EvidenceStore(tmp_path),
                           'fake-host-worker').run(host.id)
    assert host.status == 'Completed'
    record_tool_state(db, 'Nmap', 'enabled', ['ipv4-discovery', 'tcp-service-discovery'])
    from app.baseline_resolution import reconcile
    reconcile(db, db.get(Assessment, host.assessment_id), 'tool_state_changed')
    db.commit()
    return path, headers, host


def test_expanded_consent_worker_persistence_and_idempotency(client, db, expanded_setup, tmp_path):
    path, headers, host = expanded_setup
    key = str(uuid4())
    body = {'target_id': str(host.target_id), 'ports': list(range(1, 1025)),
            'profile_version': 2, 'confirmed': True}
    response = client.post(path + '/testing/service-discovery',
        headers={**headers, 'Idempotency-Key': key}, json=body)
    assert response.status_code == 201, response.text
    receipt = response.json()
    assert receipt['profile_version'] == 2 and receipt['execution_authorized'] is False
    row = db.get(BaselineExecutionRequest, UUID(receipt['execution_id']))
    assert verify(db, row)['dispatch_policy']['version'] == 2
    assert client.post(path + '/testing/service-discovery',
        headers={**headers, 'Idempotency-Key': key}, json=body).json() == receipt
    changed = {**body, 'profile_version': 1, 'ports': [80]}
    assert client.post(path + '/testing/service-discovery',
        headers={**headers, 'Idempotency-Key': key}, json=changed).status_code == 409
    class Scanner:
        config = SimpleNamespace(timeout=30, sha256='a' * 64, version='7.99')
        calls = 0
        def verify(self): pass
        def run(self, candidate, *, safe, launched, launch_guard):
            assert expanded.validate_plan(candidate)
            with launch_guard():
                assert safe()
                launched('synthetic-expanded:123:456')
            assert safe()
            self.calls += 1
            return ScanOutcome(xml(), b'', 0, 'scanner_exited', True, False)
    scanner = Scanner()
    runner = ExecutionRunner(BorrowedFactory(db), scanner, EvidenceStore(tmp_path), 'fake-service-worker')
    assert runner.run(row.id)
    assert not runner.run(row.id) and scanner.calls == 1
    assert row.status == 'Completed'
    attempt = db.scalar(select(ExecutionAttempt).where(ExecutionAttempt.request_id == row.id))
    observations = db.scalars(select(SecurityObservation).where(SecurityObservation.request_id == row.id)).all()
    assert len(observations) == 2 and all(o.attempt_id == attempt.id for o in observations)
    details = client.get(path + f'/testing/executions/{row.id}').json()
    assert details['profile_version'] == 2
    assert details['processing'][0]['version'] == '2'


@pytest.mark.parametrize('change', ['revoked', 'expired', 'missing', 'creator', 'scope', 'plan'])
def test_expanded_dispatch_rejects_lost_authority(client, db, expanded_setup, monkeypatch, change):
    path, headers, host = expanded_setup
    response = client.post(path + '/testing/service-discovery',
        headers={**headers, 'Idempotency-Key': str(uuid4())}, json={
            'target_id': str(host.target_id), 'ports': [80], 'profile_version': 2, 'confirmed': True})
    assert response.status_code == 201, response.text
    row = db.get(BaselineExecutionRequest, UUID(response.json()['execution_id']))
    consent = db.get(ServiceDiscoveryConsent, row.id)
    if change == 'revoked':
        assert client.post(path + f'/testing/service-discovery/{row.id}/revoke', headers=headers).status_code == 200
    elif change == 'expired':
        from datetime import timedelta
        monkeypatch.setattr('app.service_discovery.datetime',
                            SimpleNamespace(now=lambda tz: consent.expires_at + timedelta(seconds=1)))
    elif change == 'missing':
        original = db.get
        monkeypatch.setattr(db, 'get', lambda model, key, *a, **kw:
            None if model is ServiceDiscoveryConsent else original(model, key, *a, **kw))
    elif change == 'creator':
        from app.models import User
        db.get(User, db.get(Assessment, row.assessment_id).creator_id).status = 'disabled'
    elif change == 'scope':
        db.get(Assessment, row.assessment_id).scope_revision += 1
    else:
        # Do not tamper with immutable persistent consent: characterize bad input.
        saved = deepcopy(consent.snapshot)
        saved['preparation']['plan']['arguments'] += ['--script', 'all']
        from app.baseline_catalog import fingerprint
        original = db.get
        fake = SimpleNamespace(**{name: getattr(consent, name) for name in
            ('assessment_id', 'target_id', 'created_at', 'expires_at', 'actor_id')},
            snapshot=saved, digest=fingerprint(saved))
        monkeypatch.setattr(db, 'get', lambda model, key, *a, **kw:
            fake if model is ServiceDiscoveryConsent else original(model, key, *a, **kw))
    with pytest.raises((DispatchDenied, ValueError)):
        verify(db, row)
