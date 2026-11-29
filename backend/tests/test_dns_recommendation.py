"""DNS recommendation/dispatch fixtures only. No real network or scanners."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app import nmap_dns_profile as profile
from app.nmap_dns_results import normalize
from app.nmap_dns_adapter import DnsNmapAdapter
from app.nmap_adapter import AdapterConfig, AdapterUnavailable, ScanOutcome
from app.recommendation_planner import plan_recommendations
from app.recommended_test_consumer import dispatch_readiness
from app.recommended_test_runner import RecommendedTestRunner
from app.recommended_test_queue import RecommendedTestJob as Job
from app.recommended_normalization import process_job
from app.recommended_normalization_models import RecommendedObservation, RecommendedProcessingOutcome
from app.models import BaselineExecutionRequest
from app.execution_orchestration import ExecutionRunner
from app.execution_results import EvidenceStore
from test_automatic_service_start import automatic  # noqa: F401
from test_scheduling_start import prepared, get_review, confirm  # noqa: F401
from test_execution_orchestration import BorrowedFactory, FakeAdapter
from test_service_discovery import ServiceAdapter, xml


def output(metadata='<elem key="bind.version">fixture-version</elem>'):
    return (f'<nmaprun scanner="nmap"><host><status state="up"/>'
        '<address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="53">'
        f'<state state="open"/><script id="dns-nsid">{metadata}</script></port></ports></host>'
        '<runstats><finished exit="success"/><hosts total="1" up="1" down="0"/></runstats></nmaprun>').encode()


def observation(service='domain', port=53, **changes):
    data = {'address': '192.0.2.1', 'port': port, 'state': 'open', 'transport': 'tcp', 'service': service}
    data.update(changes)
    return SimpleNamespace(id=uuid4(), target_id=uuid4(), evidence_id=uuid4(),
        observation_type='service_discovery', is_partial=False, data=data)


def test_dns_evidence_produces_only_dns_not_nikto_or_zap_and_keeps_identity():
    source = observation()
    item, = plan_recommendations([source])
    assert item['suggested_tool'] == 'Nmap'
    assert item['proposed_test']['profile_id'] == profile.PROFILE_ID
    assert 'does not establish a vulnerability' in item['reason']
    assert item['source_evidence_id'] == source.evidence_id
    assert item['id'] == plan_recommendations([source])[0]['id']
    source.is_partial = True
    assert plan_recommendations([source]) == []


@pytest.mark.parametrize('changes', [{'port': 5353}, {'state': 'filtered'}, {'transport': 'udp'},
                                    {'service': 'dns'}, {'service': 'unknown'}])
def test_dns_rule_requires_explicit_supported_evidence(changes):
    source = observation()
    source.data.update(changes)
    assert plan_recommendations([source]) == []


def test_http_recommendation_identity_is_not_changed_by_dns_rule():
    source = observation('http', 80)
    original = next(i for i in plan_recommendations([source]) if i['suggested_tool'] == 'Nikto')
    mixed = plan_recommendations([source, observation()])
    assert next(i for i in mixed if i['suggested_tool'] == 'Nikto') == original


@pytest.mark.parametrize('target,port,service', [('example.test', 53, 'domain'),
    ('192.0.2.0/24', 53, 'domain'), ('::1', 53, 'domain'), ('192.0.2.1', 5353, 'domain'),
    ('192.0.2.1', True, 'domain'), ('192.0.2.1', 53, 'http')])
def test_dns_plan_has_no_target_or_transport_expansion(target, port, service):
    with pytest.raises(ValueError): profile.plan(target, port, service)


def test_dns_plan_rejects_arbitrary_parameters_and_requires_boundary():
    candidate = profile.plan('192.0.2.1', 53, 'domain')
    assert profile.validate_plan(candidate)
    changed = {**candidate, 'arguments': ['--script', 'all']}
    assert not profile.validate_plan(changed)
    job = SimpleNamespace(execution_plan=candidate, tool='Nmap', profile_id=profile.PROFILE_ID,
                          profile_version=1, status='Queued')
    assert not dispatch_readiness(job)
    assert dispatch_readiness(job, boundary_enforced=True)
    job.tool = 'Nikto'
    assert not dispatch_readiness(job, boundary_enforced=True)
    adapter = DnsNmapAdapter(AdapterConfig('/usr/bin/nmap', 'a' * 64, '7.99', 60, 1024))
    with pytest.raises(AdapterUnavailable): adapter.launch_context(candidate, False)
    with pytest.raises(AdapterUnavailable):
        DnsNmapAdapter(AdapterConfig('/usr/bin/nmap', 'a' * 64, '7.99'))


def test_dns_adapter_has_exact_argv_and_reuses_endpoint_containment(monkeypatch):
    from pathlib import Path
    monkeypatch.setattr(Path, 'stat', lambda *a, **kw: SimpleNamespace(st_uid=0, st_mode=0o755))
    monkeypatch.setattr(Path, 'is_symlink', lambda *a: False)
    candidate = profile.plan('192.0.2.1', 53, 'domain')
    boundary = SimpleNamespace(launch_context=lambda plan: (('pinned-fds',), plan))
    adapter = DnsNmapAdapter(AdapterConfig('/usr/bin/nmap', 'a' * 64, '7.99', 60, 1024), boundary=boundary)
    command = adapter.command(candidate, False)
    assert command == ['/usr/bin/nmap', '--datadir', '/usr/share/nmap',
                       *profile.authority()['arguments'], '192.0.2.1']
    assert command[command.index('--script') + 1] == 'dns-nsid'
    assert '--script-args' not in command and '-sU' not in command and '-sV' not in command
    assert adapter.launch_context(candidate, False)[1] == candidate
    assert adapter.environment()['NMAP_UNPRIVILEGED'] == '1'
    monkeypatch.setattr(Path, 'stat', lambda *a, **kw: SimpleNamespace(st_uid=1000, st_mode=0o777))
    with pytest.raises(AdapterUnavailable): adapter.command(candidate, False)


def test_dns_boundary_preserves_nikto_dns_denial_and_allows_only_exact_tcp_53():
    from app.nikto_network_boundary import NamespaceBoundary, DnsNamespaceBoundary
    with pytest.raises(AdapterUnavailable): NamespaceBoundary().firewall_rules('192.0.2.1', 53)
    boundary = DnsNamespaceBoundary()
    rules = boundary.firewall_rules('192.0.2.1', 53)
    assert 'ip daddr 192.0.2.1 tcp dport 53 accept;' in rules
    assert 'udp' not in rules and 'meta nfproto ipv6 drop' in rules and 'policy drop' in rules
    assert 'daddr' not in boundary.firewall_rules(None, None)
    for target, port in [('127.0.0.1', 53), ('example.test', 53), ('192.0.2.1', 80),
                         ('192.0.2.1', True), ('10.0.2.2', 53)]:
        with pytest.raises(AdapterUnavailable): boundary.firewall_rules(target, port)


def test_only_structured_dns_metadata_is_normalized_without_vulnerability_claims():
    result, = normalize(output('<elem key="id.server">fixture</elem><elem key="bind.version">2.51</elem>'
        '<table key="NSID"><elem key="raw">test</elem><elem key="hex">74657374</elem></table>'),
        profile.plan('192.0.2.1', 53, 'domain'))
    assert result['type'] == 'dns_service_metadata'
    assert result['data']['metadata'] == {'id.server': 'fixture', 'bind.version': '2.51', 'nsid_hex': '74657374'}
    assert result['data']['interpretation'] == 'server_metadata_only_not_a_vulnerability'
    assert 'severity' not in result['data']


@pytest.mark.parametrize('content', [b'', b'<broken>', output(''),
    output().replace(b'exit="success"', b'exit="error"'),
    output().replace(b'192.0.2.1', b'192.0.2.2'),
    output().replace(b'portid="53"', b'portid="80"'),
    output().replace(b'protocol="tcp"', b'protocol="udp"'),
    output().replace(b'dns-nsid', b'dns-zone-transfer'),
    output('<elem key="bind.version">one</elem><elem key="bind.version">two</elem>'),
    output('<elem key="bind.version">bad&#10;value</elem>'),
    b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + output(),
    output('<table key="NSID"><elem key="raw">test</elem><elem key="hex">0000</elem></table>')])
def test_malformed_partial_ambiguous_or_wrong_endpoint_results_fail_closed(content):
    with pytest.raises(ValueError): normalize(content, profile.plan('192.0.2.1', 53, 'domain'))


@pytest.fixture
def accepted_dns(client, db, automatic, tmp_path):
    path, headers = automatic
    result = confirm(client, path, headers, get_review(client, path)['start_review'])
    assert result.status_code == 201, result.text
    rows = db.scalars(select(BaselineExecutionRequest).where(
        BaselineExecutionRequest.assessment_id == UUID(result.json()['assessment_id'])
    ).order_by(BaselineExecutionRequest.profile_id)).all()
    assert len(rows) == 2
    host, service = rows
    tmp_path.chmod(0o700)
    factory, store = BorrowedFactory(db), EvidenceStore(tmp_path)
    assert ExecutionRunner(factory, FakeAdapter(), store, 'fake-host').run(host.id)
    class DNSService(ServiceAdapter):
        def run(self, candidate, **kwargs):
            from dataclasses import replace
            return replace(super().run(candidate, **kwargs), stdout=xml([(53, 'open', 'domain', 'probed', None)]))
    assert ExecutionRunner(factory, DNSService(), store, 'fake-service').run(service.id)
    listing = client.get(path + '/testing/recommendations').json()
    item, = listing['recommendations']
    assert item['suggested_tool'] == 'Nmap' and item['source_test']['execution_id'] == str(service.id)
    endpoint = path + f"/testing/recommendations/{item['id']}"
    assert client.get(endpoint + '/start-readiness').json()['ready'] is False
    assert client.post(path + '/testing/completion/decisions', headers=headers, json={
        'recommendation_id': item['id'], 'decision': 'Reviewed', 'review_outcome': 'Accepted'}).status_code == 200
    return path, headers, item, endpoint


class Boundary:
    enforced = False
    @contextmanager
    def restrict(self, target, port):
        assert target == '192.0.2.1' and port == 53
        self.enforced = True
        try: yield self
        finally: self.enforced = False


class Scanner:
    calls = 0
    outcome = ScanOutcome(output(), b'', 0, 'scanner_exited', True, False)
    def run(self, candidate, *, safe, launched, launch_guard):
        assert profile.validate_plan(candidate)
        with launch_guard():
            assert safe()
            launched('synthetic-dns:123:456')
        assert safe()
        self.calls += 1
        return self.outcome


def test_dns_review_queue_worker_evidence_processing_and_no_duplicate(client, db, accepted_dns):
    path, headers, item, endpoint = accepted_dns
    ready = client.get(endpoint + '/start-readiness').json()
    assert ready['ready'] and ready['endpoint'] == 'tcp://192.0.2.1:53'
    response = client.post(endpoint + '/start', headers=headers, json={'snapshot_digest': ready['snapshot_digest']})
    assert response.status_code == 202, response.text
    job = db.get(Job, UUID(response.json()['id']))
    before = deepcopy(job.authorization_snapshot)
    assert response.json()['tool'] == 'Nmap' and response.json()['profile_id'] == profile.PROFILE_ID
    assert client.post(endpoint + '/start', headers=headers,
        json={'snapshot_digest': ready['snapshot_digest']}).json()['id'] == str(job.id)
    assert client.post(endpoint + '/start', headers={},
        json={'snapshot_digest': ready['snapshot_digest']}).status_code == 403
    scanner = Scanner()
    runner = RecommendedTestRunner(BorrowedFactory(db), scanner, boundary=Boundary())
    assert runner.run(job.id) and job.status == 'Completed'
    assert not runner.run(job.id) and scanner.calls == 1
    assert job.authorization_snapshot == before and job.stdout == output()
    assert process_job(db, job.id).status == 'Succeeded'
    assert len(db.scalars(select(RecommendedObservation).where(RecommendedObservation.job_id == job.id)).all()) == 1
    assert len(db.scalars(select(RecommendedProcessingOutcome).where(RecommendedProcessingOutcome.job_id == job.id)).all()) == 1
    details = client.get(path + f'/testing/executions/{job.id}').json()
    assert details['test_name'] == 'DNS Service Identification'
    assert details['evidence'][0]['format'] == 'nmap-xml'
    assert details['observations'][0]['type'] == 'dns_service_metadata'
    original = client.get(path + f'/testing/executions/{job.id}/evidence/{job.id}')
    assert original.status_code == 200 and original.json()['content'] == output().decode()


@pytest.mark.parametrize('change', ['expiry', 'scope', 'rejected', 'tool'])
def test_dns_dispatch_revalidates_authority(client, db, accepted_dns, monkeypatch, change):
    path, headers, item, endpoint = accepted_dns
    ready = client.get(endpoint + '/start-readiness').json()
    response = client.post(endpoint + '/start', headers=headers, json={'snapshot_digest': ready['snapshot_digest']})
    assert response.status_code == 202, response.text
    job = db.get(Job, UUID(response.json()['id']))
    if change == 'expiry':
        from datetime import datetime
        expiry = datetime.fromisoformat(job.authorization_snapshot['expires_at'])
        monkeypatch.setattr('app.recommended_test_authorization.datetime',
            SimpleNamespace(fromisoformat=datetime.fromisoformat, now=lambda tz: expiry + timedelta(seconds=1)))
    elif change == 'scope':
        from app.models import Assessment
        db.get(Assessment, job.assessment_id).scope_revision += 1
    elif change == 'tool':
        from app.baseline_maintenance import record_tool_state
        record_tool_state(db, 'Nmap', 'disabled', [])
    else:
        assert client.post(path + '/testing/completion/decisions', headers=headers, json={
            'recommendation_id': item['id'], 'decision': 'Reviewed', 'review_outcome': 'Rejected'}).status_code == 200
    scanner = Scanner()
    assert not RecommendedTestRunner(BorrowedFactory(db), scanner, boundary=Boundary()).run(job.id)
    assert job.status == 'Blocked' and scanner.calls == 0


def test_dns_start_rejects_missing_csrf_and_stale_snapshot(client, db, accepted_dns):
    _, headers, _, endpoint = accepted_dns
    ready = client.get(endpoint + '/start-readiness').json()
    assert ready['ready']
    assert client.post(endpoint + '/start', json={'snapshot_digest': ready['snapshot_digest']}).status_code == 403
    assert client.post(endpoint + '/start', headers=headers,
                       json={'snapshot_digest': '0' * 64}).status_code == 409


@pytest.mark.parametrize('terminated,partial,exit_code,reason,status', [
    (True, True, None, 'execution_timeout', 'Failed'),
    (True, True, None, 'runtime_safety_lost', 'Failed'),
    (False, True, None, 'termination_unverified', 'Running'),
])
def test_dns_failure_and_uncertainty_never_create_metadata(client, db, accepted_dns,
        terminated, partial, exit_code, reason, status):
    _, headers, _, endpoint = accepted_dns
    ready = client.get(endpoint + '/start-readiness').json()
    response = client.post(endpoint + '/start', headers=headers, json={'snapshot_digest': ready['snapshot_digest']})
    assert response.status_code == 202, response.text
    job = db.get(Job, UUID(response.json()['id']))
    scanner = Scanner()
    scanner.outcome = ScanOutcome(output(), b'', exit_code, reason, terminated, partial)
    runner = RecommendedTestRunner(BorrowedFactory(db), scanner, boundary=Boundary())
    assert runner.run(job.id)
    assert job.status == status and job.output_partial is True
    assert not runner.run(job.id) and scanner.calls == 1
    assert db.scalars(select(RecommendedObservation).where(RecommendedObservation.job_id == job.id)).all() == []


def test_dns_evidence_and_recommendations_are_isolated_from_other_analysts(client, db, accepted_dns):
    path, owner_headers, _, endpoint = accepted_dns
    ready = client.get(endpoint + '/start-readiness').json()
    queued = client.post(endpoint + '/start', headers=owner_headers,
                         json={'snapshot_digest': ready['snapshot_digest']})
    assert queued.status_code == 202, queued.text
    job_id = queued.json()['id']
    from test_assessments import add_analyst, sign_in
    user = add_analyst(db, 'dns-other-' + uuid4().hex)
    headers = sign_in(client, user.username)
    assert client.get(path + '/testing/recommendations').status_code == 404
    assert client.get(endpoint + '/start-readiness').status_code == 404
    assert client.get(path + f'/testing/executions/{job_id}').status_code == 404
    assert client.get(path + f'/testing/executions/{job_id}/evidence/{job_id}').status_code == 404
    assert client.post(endpoint + '/start', headers=headers,
                       json={'snapshot_digest': 'a' * 64}).status_code == 404
