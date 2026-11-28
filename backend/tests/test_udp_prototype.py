"""Offline probe characterization. No scanner or operational database access."""
from contextlib import contextmanager
import json
import os
from types import SimpleNamespace

import pytest

from app import nmap_udp_prototype as module
from app.nmap_adapter import AdapterUnavailable


def test_udp_prototype_is_disabled_and_has_no_registered_adapter():
    from app.tool_adapter_registry import resolve_adapter
    assert module.EXECUTION_ENABLED is False
    with pytest.raises(ValueError):
        resolve_adapter('Nmap', 'udp-service-discovery', None)


@pytest.mark.parametrize('target,port', [('192.0.2.1', 53), (None, 53), ('192.0.2.1', None)])
def test_probe_rejects_any_network_endpoint_before_launch(monkeypatch, target, port):
    def forbidden(*args, **kwargs):
        pytest.fail('A disconnected-only prototype must not launch endpoint networking')
    monkeypatch.setattr(module.subprocess, 'Popen', forbidden)
    with pytest.raises(AdapterUnavailable, match='disconnected_only'):
        with module.DisconnectedUdpProbeBoundary().restrict(target, port):
            pytest.fail('must not enter')


def test_probe_requires_explicit_opt_in_before_setup(monkeypatch):
    monkeypatch.delenv('UPTIP_UDP_PROTOTYPE_TEST', raising=False)
    monkeypatch.setattr(module, 'verify_privileges', lambda: pytest.fail('must not set up'))
    with pytest.raises(AdapterUnavailable, match='explicit_opt_in'):
        module.run_disconnected_probe()


@pytest.mark.parametrize('plan', [None, {'target': '192.0.2.1', 'port': 53}])
def test_inactive_probe_cannot_issue_a_child_hook(plan):
    with pytest.raises(AdapterUnavailable, match='disconnected_only'):
        module.DisconnectedUdpProbeBoundary().launch_context(plan)


@pytest.fixture
def simulated_probe(monkeypatch):
    monkeypatch.setenv('UPTIP_UDP_PROTOTYPE_TEST', '1')
    calls = []
    monkeypatch.setattr(module, 'verify_privileges', lambda: calls.append('parent_capability_check'))
    monkeypatch.setattr(module, 'trusted_tool', lambda path: '/trusted/python')
    report = {
        'raw_udp': True, 'raw_icmp': True, 'udp': True, 'raw_tcp': False,
        'packet': False, 'ipv6': False, 'unix': False, 'readonly': True,
        'escape_denied': True, 'no_new_privileges': 1,
        'caps': {k: 1 << 13 for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd')},
        'network_namespace': 'net:[fixture-child]', 'user_namespace': 'user:[fixture-child]',
    }

    class Boundary:
        @contextmanager
        def restrict(self, target, port):
            assert target is None and port is None
            calls.append('enter_disconnected')
            try:
                yield self
            finally:
                calls.append('cleanup')

        def launch_context(self, plan):
            assert plan is None
            return (), lambda: None

    def run(argv, **options):
        assert argv == ['/trusted/python', '-I', '-c', module.PROBE]
        assert options['timeout'] == 10 and options['check'] is True
        assert options['env'] == module.ENV and options['cwd'] == '/'
        assert options['pass_fds'] == ()
        calls.append('fixed_probe_only')
        return SimpleNamespace(stdout=json.dumps(report).encode())

    monkeypatch.setattr(module, 'DisconnectedUdpProbeBoundary', Boundary)
    monkeypatch.setattr(module.subprocess, 'run', run)
    return report, calls


def test_offline_probe_never_grants_dispatch_authority(simulated_probe):
    report, calls = simulated_probe
    result = module.run_disconnected_probe()
    assert result['execution_enabled'] is False and result['parent_unchanged'] is True
    assert result['nmap_udp_compatibility'] == result['endpoint_containment'] == 'unverified'
    assert calls == ['parent_capability_check', 'enter_disconnected', 'fixed_probe_only',
                     'cleanup', 'parent_capability_check']


@pytest.mark.parametrize('field,value', [
    ('raw_udp', False), ('raw_icmp', False), ('packet', True), ('raw_tcp', True),
    ('ipv6', True), ('unix', True), ('readonly', False), ('escape_denied', False),
    ('no_new_privileges', 0), ('caps', {}),
    ('network_namespace', os.readlink('/proc/self/ns/net')),
    ('user_namespace', os.readlink('/proc/self/ns/user')),
])
def test_unverified_probe_guarantees_fail_closed(simulated_probe, field, value):
    report, calls = simulated_probe
    report[field] = value
    with pytest.raises(AdapterUnavailable, match='guarantees_unverified'):
        module.run_disconnected_probe()
    assert 'cleanup' in calls


def test_kali_disconnected_udp_raw_socket_probe():
    if os.environ.get('UPTIP_UDP_PROTOTYPE_TEST') != '1':
        pytest.skip('Explicit rootless Kali disconnected UDP probe opt-in required')
    result = module.run_disconnected_probe()
    assert result['parent_unchanged'] is True and result['execution_enabled'] is False
