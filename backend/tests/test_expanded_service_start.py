"""New Start policy v4, immutable historical definitions, no real scanners."""
from copy import deepcopy
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app import service_start_preparation as policy
from app.baseline_catalog import fingerprint
from app.baseline_resolution import evaluate
from app.dispatch_policy import PROFILE
from app.scheduling_policy import prepare as prepare_host
from app.execution_orchestration import ExecutionRunner, claim
from app.execution_results import EvidenceStore
from app.dispatch_verification import DispatchDenied, verify
from app.models import BaselineExecutionRequest, ServiceDiscoveryConsent
from test_automatic_service_start import automatic  # noqa: F401
from test_scheduling_start import prepared, get_review, confirm  # noqa: F401
from test_execution_orchestration import FakeAdapter, BorrowedFactory
from test_service_discovery import ServiceAdapter


@pytest.fixture
def host_preparation():
    assessment = SimpleNamespace(id=uuid4(), status='Draft', scope_revision=1)
    target = SimpleNamespace(id=uuid4(), kind='IP address', normalized_value='192.0.2.1',
        revision=1, scope_revision=1, scope_status='in_scope')
    tool = SimpleNamespace(state='enabled', revision=1, capabilities=['ipv4-discovery', 'tcp-service-discovery'])
    decision = evaluate(target, 1, PROFILE, tool)
    evaluation = SimpleNamespace(id=uuid4(), decision=decision, fingerprint=fingerprint(decision))
    facts, _ = prepare_host(assessment, target, {'profile_id': 'network-discovery', 'status': 'resolved'},
                             evaluation, tool, 'in_scope', 'a' * 64)
    assert facts is not None
    return facts


def test_current_start_preparation_selects_expanded_profile(host_preparation):
    current = policy.prepare(host_preparation)
    assert policy.VERSION == 4 and policy.validate(current)
    assert current['scheduling_policy']['version'] == 4
    assert current['plan']['profile_version'] == 2
    assert current['authorized_tcp_ports'] == list(policy.EXPANDED_BASELINE_PORTS)
    assert len(current['authorized_tcp_ports']) == 1006
    assert set(policy.BASELINE_PORTS).issubset(current['authorized_tcp_ports'])


@pytest.mark.parametrize('version,ports', [(1, [22]), (2, [80, 443]),
    (3, [80, 443, 3000, 5000, 8000, 8080, 8443, 8888])])
def test_historical_preparations_still_validate_without_upgrading(host_preparation, version, ports):
    value = policy.prepare(host_preparation, ports, version=version)
    before = deepcopy(value)
    assert policy.validate(value)
    assert value == before
    assert value['scheduling_policy']['version'] == version
    assert value['plan']['profile_version'] == 1
    assert value['plan']['ports'] == ports
    # Current default cannot be substituted into a historical consent.
    changed = deepcopy(value)
    changed['scheduling_policy'] = policy.policy(4)
    changed['fingerprint'] = fingerprint({k: v for k, v in changed.items() if k != 'fingerprint'})
    assert not policy.validate(changed)


@pytest.mark.parametrize('ports', [[], [22], [80, 443], [8081]])
def test_current_port_boundary_is_never_broadened(monkeypatch, ports):
    monkeypatch.setattr('app.scope_ports.authorized_ports', lambda *args: ports)
    assert policy.ports_for(None, uuid4(), '192.0.2.1') == (ports or list(policy.EXPANDED_BASELINE_PORTS))
    assert policy.ports_for(None, uuid4(), '192.0.2.1', 3) == [p for p in policy.BASELINE_PORTS if not ports or p in ports]


def test_expanded_definition_cannot_be_mutated(monkeypatch):
    monkeypatch.setattr(policy, 'EXPANDED_BASELINE_PORTS', (1, 65535))
    with pytest.raises(ValueError, match='definition changed'):
        policy.policy(4)


def test_new_start_atomically_queues_v2_waits_for_host_and_preserves_receipt(client, db, automatic, tmp_path):
    path, headers = automatic
    review = get_review(client, path)['start_review']
    assert review['confirmation_possible']
    activity = next(a for a in review['eligible_activities'] if a['profile_id'] == 'service-discovery')
    assert activity['version'] == 2
    assert activity['scheduling_preparation']['authorized_tcp_ports'] == list(policy.EXPANDED_BASELINE_PORTS)
    key = str(uuid4())
    result = confirm(client, path, headers, review, key)
    assert result.status_code == 201, result.text
    assert result.json()['queued_execution_count'] == 2
    assert confirm(client, path, headers, review, key).json() == result.json()
    # A marked disposable database may retain unrelated assessment fixtures.
    # Count every request for this assessment, so extra scheduling still fails.
    requests = db.scalars(select(BaselineExecutionRequest).where(
        BaselineExecutionRequest.assessment_id == UUID(result.json()['assessment_id'])
    ).order_by(BaselineExecutionRequest.profile_id)).all()
    assert len(requests) == 2
    host, service = requests
    assert service.profile_version == 2
    receipt = db.get(ServiceDiscoveryConsent, service.id)
    original = deepcopy((receipt.snapshot, receipt.digest))
    assert claim(BorrowedFactory(db), service.id, 'early-service', 30) is None
    assert service.status == 'Queued'
    with pytest.raises(DispatchDenied, match='host_discovery_dependency_pending'):
        verify(db, service)
    tmp_path.chmod(0o700)
    store = EvidenceStore(tmp_path)
    assert ExecutionRunner(BorrowedFactory(db), FakeAdapter(), store, 'fake-host').run(host.id)
    scanner = ServiceAdapter()
    runner = ExecutionRunner(BorrowedFactory(db), scanner, store, 'fake-expanded-service')
    assert runner.run(service.id) and service.status == 'Completed'
    assert not runner.run(service.id) and scanner.calls == 1
    assert (receipt.snapshot, receipt.digest) == original
    overview = client.get(path + '/testing').json()
    assert overview['counts']['completed'] == 2
    assert client.get(path + '/testing/recommendations').json()['count'] == 2
