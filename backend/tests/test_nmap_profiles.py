"""Offline profile routing: registration never grants dispatch permission."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from app.dispatch_policy import plan as host_plan
from app.nmap_service_profile import plan as service_plan
from app.nmap_profiles import PROFILES, resolve, validate_plan


def test_registry_retains_historical_identities_and_processor_versions():
    assert len({(p.profile_id, p.version) for p in PROFILES}) == len(PROFILES)
    assert (resolve('network-discovery', 2).processor,
            resolve('network-discovery', 2).processor_version) == ('nmap-host-discovery', '2')
    assert (resolve('service-discovery', 1).processor,
            resolve('service-discovery', 1).processor_version) == ('nmap-service-discovery', '1')


@pytest.mark.parametrize('identity,version', [
    ('unknown', 1), ('network-discovery', 1), ('service-discovery', 3),
    ('service-discovery', True), ('network-discovery', '2'), (None, 2),
])
def test_unregistered_profiles_fail_closed(identity, version):
    with pytest.raises(ValueError, match='unsupported_nmap_profile'):
        resolve(identity, version)


@pytest.mark.parametrize('candidate', [None, [], {}, {'profile_id': 'service-discovery'}])
def test_invalid_plan_shapes_are_rejected(candidate):
    assert not validate_plan(candidate)


@pytest.mark.parametrize('factory', [host_plan, lambda target: service_plan(target, [22, 443])])
def test_registered_plans_remain_exact(factory):
    value = factory('192.0.2.1')
    assert validate_plan(value)
    for field, replacement in [('arguments', ['--script', 'all']),
                               ('target', 'example.com'), ('parameter_digest', '0' * 64),
                               ('profile_version', 999)]:
        changed = deepcopy(value)
        changed[field] = replacement
        assert not validate_plan(changed)


def test_parser_routing_and_parameter_binding(monkeypatch):
    from app import execution_results
    calls = []
    monkeypatch.setattr(execution_results, 'parse_discovery',
                        lambda content, target: calls.append(('host', target)) or {'status': 'up'})
    monkeypatch.setattr(execution_results, 'parse_services',
                        lambda content, target, ports, **kwargs: calls.append(('service', target, ports)) or [])
    assert resolve('network-discovery', 2).observations(b'fixture', host_plan('192.0.2.1')) == [{'status': 'up'}]
    assert resolve('service-discovery', 1).observations(b'fixture', service_plan('192.0.2.1', [22])) == []
    with pytest.raises(ValueError):
        resolve('network-discovery', 2).observations(b'fixture', service_plan('192.0.2.1', [22]))
    assert calls == [('host', '192.0.2.1'), ('service', '192.0.2.1', [22])]


def test_unknown_attempt_never_falls_through_to_host_parser():
    from app.execution_results import process
    class NoDatabase:
        def scalar(self, query):
            pytest.fail('Unsupported profile reached persistence')
    attempt = SimpleNamespace(id=1, request_id=2, assessment_id=3, target_id=4,
                              profile_id='future-profile', profile_version=1)
    evidence = SimpleNamespace(attempt_id=1, request_id=2, assessment_id=3, target_id=4,
                               tool='Nmap', format='nmap-xml')
    with pytest.raises(ValueError, match='unsupported_nmap_profile'):
        process(NoDatabase(), attempt, evidence, b'fixture')
