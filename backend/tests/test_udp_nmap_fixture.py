"""No live scan unless explicit opt-in; the target can only be fixture loopback."""
from copy import deepcopy
import os

import pytest

from app.nmap_adapter import AdapterConfig, AdapterUnavailable
from app.nmap_adapter import verify_privileges
from app.nmap_udp_prototype import EXECUTION_ENABLED
from udp_nmap_fixture import (LoopbackFixtureBoundary, LoopbackNmapAdapter, PLAN,
                              configure_loopback, check_route_access, run_loopback_nmap_probe)


def config():
    return AdapterConfig('/trusted/nmap', 'a' * 64, '7.99', 20, 1024 * 1024, 1)


@pytest.mark.parametrize('change', [{'target':'192.0.2.1'}, {'port':53},
    {'purpose':'dispatch'}, {'arguments':['--script','all']}])
def test_only_fixed_loopback_fixture_plan_is_accepted(change):
    adapter = LoopbackNmapAdapter(config(), None)
    candidate = {**deepcopy(PLAN), **change}
    assert not adapter.validate_execution_plan(candidate)
    with pytest.raises(AdapterUnavailable, match='plan_invalid'):
        adapter.command(candidate, False)


def test_fixture_command_is_bounded_and_does_not_accept_scripts_or_other_targets():
    adapter = LoopbackNmapAdapter(config(), None)
    assert adapter.command(PLAN, False) == ['/trusted/nmap', '--privileged', '--send-ip',
        '-sU', '-Pn', '-n', '-p', '53999', '--max-retries', '0', '--max-rate', '2',
        '--host-timeout', '10s', '-oX', '-', '127.0.0.1']
    assert EXECUTION_ENABLED is False
    assert 'NMAP_UNPRIVILEGED' not in adapter.environment()
    assert 'NMAP_PRIVILEGED' not in adapter.environment()


@pytest.mark.parametrize('timeout,limit', [(21,1024), (20,1024 * 1024 + 1)])
def test_fixture_rejects_excessive_resource_limits(timeout, limit):
    with pytest.raises(AdapterUnavailable, match='limits_invalid'):
        LoopbackNmapAdapter(AdapterConfig('/trusted/nmap','a'*64,'7.99',timeout,limit,1), None)


def test_fixture_network_setup_requires_live_disconnected_boundary():
    with pytest.raises(AdapterUnavailable, match='isolation_required'):
        configure_loopback(LoopbackFixtureBoundary())
    with pytest.raises(AdapterUnavailable, match='disconnected_only'):
        check_route_access(LoopbackFixtureBoundary())


@pytest.mark.parametrize('target,port', [('192.0.2.1',53), ('127.0.0.1',53999), (None,53)])
def test_fixture_refuses_external_endpoint_setup(target, port):
    with pytest.raises(AdapterUnavailable, match='external_endpoint_forbidden'):
        LoopbackFixtureBoundary().firewall_rules(target, port)


def test_fixture_firewall_is_loopback_only_and_default_deny():
    rules = LoopbackFixtureBoundary().firewall_rules(None, None)
    assert rules.count('policy drop') == 3
    assert rules.count('ip saddr 127.0.0.1 ip daddr 127.0.0.1') == 4
    assert 'tcp' not in rules and '53999' in rules
    assert rules.count('meta nfproto ipv6 drop') == 2


def test_nmap_fixture_requires_separate_explicit_opt_in(monkeypatch):
    monkeypatch.delenv('UPTIP_UDP_NMAP_FIXTURE_TEST', raising=False)
    with pytest.raises(AdapterUnavailable, match='explicit_opt_in'):
        run_loopback_nmap_probe(config())


def test_kali_netlink_route_fixture_safety():
    if os.environ.get('UPTIP_UDP_NMAP_FIXTURE_TEST') != '1':
        pytest.skip('Explicit isolated route-socket fixture opt-in required')
    verify_privileges()
    before = os.readlink('/proc/self/ns/net')
    boundary = LoopbackFixtureBoundary()
    with boundary.restrict(None, None):
        configure_loopback(boundary)
        check_route_access(boundary)
    verify_privileges()
    assert not boundary.enforced and os.readlink('/proc/self/ns/net') == before


def test_kali_nmap_udp_loopback_compatibility():
    if os.environ.get('UPTIP_UDP_NMAP_FIXTURE_TEST') != '1':
        pytest.skip('Explicit isolated Nmap loopback fixture opt-in required')
    required = [os.environ.get('UPTIP_TEST_NMAP_' + key) for key in ('EXECUTABLE','SHA256','VERSION')]
    if not all(required):
        pytest.fail('Provide the administrator-verified Nmap executable, SHA256 and version')
    outcome = run_loopback_nmap_probe(AdapterConfig(*required, 20, 1024 * 1024, 1))
    # A failed scanner is a failed compatibility check, never an acceptance pass.
    assert outcome.terminated and not outcome.partial and outcome.exit_code == 0, (
        f'UDP compatibility failed: reason={outcome.reason}, exit={outcome.exit_code}, '
        f'terminated={outcome.terminated}; fixture-only stderr={outcome.stderr[:2048]!r}')
    import xml.etree.ElementTree as ET
    root = ET.fromstring(outcome.stdout)
    hosts = root.findall('host')
    assert len(hosts) == 1
    assert [a.get('addr') for a in hosts[0].findall('address') if a.get('addrtype') == 'ipv4'] == ['127.0.0.1']
    ports = hosts[0].findall('ports/port')
    assert len(ports) == 1 and ports[0].get('protocol') == 'udp' and ports[0].get('portid') == '53999'
    assert ports[0].find('state').get('state') == 'open', 'open|filtered is not positive discovery evidence'
    assert root.find('runstats/finished').get('exit') == 'success'
