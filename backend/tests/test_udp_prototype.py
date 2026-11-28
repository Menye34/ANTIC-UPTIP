"""Offline probe characterization. No scanner or operational database access."""
from contextlib import contextmanager
import ctypes
import ctypes.util
import ast
import errno
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import nmap_udp_prototype as module
from app.nmap_adapter import AdapterUnavailable


@pytest.mark.parametrize('mounted,denial,expected', [
    (True, errno.EROFS, True), (True, errno.EACCES, False),
    (False, errno.EROFS, False), (False, errno.EACCES, False), (True, 0, False),
])
def test_readonly_probe_requires_both_mount_and_erofs(mounted, denial, expected):
    # Execute the actual child helper, not a separate model of its logic.
    helper = next(node for node in ast.parse(module.PROBE).body
                  if isinstance(node, ast.FunctionDef) and node.name == 'readonly_check')
    def open_file(path, flags):
        assert path == '/fixture' and flags == os.O_WRONLY
        if denial:
            raise OSError(denial, 'fixture')
        return 999
    namespace = {'errno': errno, 'os': SimpleNamespace(
        statvfs=lambda path: SimpleNamespace(f_flag=os.ST_RDONLY if mounted else 0),
        ST_RDONLY=os.ST_RDONLY, O_WRONLY=os.O_WRONLY, open=open_file, close=lambda fd: None)}
    exec(compile(ast.Module(body=[helper], type_ignores=[]), '<readonly-probe>', 'exec'), namespace)
    result = namespace['readonly_check']('/fixture')
    assert result == {'readonly': expected, 'readonly_mount': mounted, 'readonly_open_errno': denial}


@pytest.mark.parametrize('route_lookup,raw_capture', [(False,False),(True,False),(True,True)])
def test_native_seccomp_policy_compiles_without_repeated_argument_comparisons(route_lookup, raw_capture):
    """Use the real library, but never install a filter or change privileges."""
    name = ctypes.util.find_library('seccomp')
    if not name:
        pytest.skip('Native libseccomp is required for compilation regression')
    lib = ctypes.CDLL(name, use_errno=True)
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]

    class Compare(ctypes.Structure):
        _fields_ = [('arg', ctypes.c_uint), ('op', ctypes.c_int), ('a', ctypes.c_uint64), ('b', ctypes.c_uint64)]

    context = module._build_seccomp_filter(lib, Compare, route_lookup=route_lookup, raw_capture=raw_capture)
    assert context
    lib.seccomp_release(context)


def test_protocol_filter_keeps_only_icmp_and_udp():
    calls = []

    class Library:
        def seccomp_init(self, action): return 1
        def seccomp_syscall_resolve_name(self, name): return 1 if name == b'socket' else 2
        def seccomp_rule_add(self, context, action, name, count, *comparisons):
            assert len({item[0] for item in comparisons}) == count
            calls.append((name, comparisons))
            return 0
        def seccomp_release(self, context): pass

    module._build_seccomp_filter(Library(), lambda *args: args)
    protocol_rules = [comparison for name, values in calls if name == 1
                      for comparison in values if comparison[0] == 2]
    for protocol in (*range(256), 65535, 2**32 - 1):
        denied = any((op == 4 and protocol == value) or (op == 6 and protocol > value)
                     for _, op, value, _ in protocol_rules)
        assert denied is (protocol not in (1, 17))


@pytest.mark.parametrize('route_lookup,raw_capture', [(False,False),(True,False),(True,True)])
def test_complete_socket_filter_keeps_modes_and_other_netlink_protocols_separate(route_lookup, raw_capture):
    rules = []
    class Library:
        def seccomp_init(self, action): return 1
        def seccomp_syscall_resolve_name(self, name): return 1 if name == b'socket' else 2
        def seccomp_rule_add(self, context, action, name, count, *comparisons):
            assert len({item[0] for item in comparisons}) == count
            if name == 1: rules.append(comparisons)
            return 0
        def seccomp_release(self, context): pass
    module._build_seccomp_filter(Library(), lambda *args: args, route_lookup=route_lookup, raw_capture=raw_capture)
    def matches(comparison, values):
        index, op, a, b = comparison
        v = values[index]
        return {1: v != a, 4: v == a, 6: v > a, 7: (v & a) == b}[op]
    for family in range(65):
        for protocol in (*range(33), 255, 2**32 - 1):
            for kind in (1, 2, 3, 0x80002, 0x80003):
                values = (family, kind, protocol)
                denied = any(all(matches(c, values) for c in rule) for rule in rules)
                allowed = family == 2 and protocol in (1,17)
                allowed = allowed or (route_lookup and family == 16 and protocol == 0)
                allowed = allowed or (route_lookup and family == 2 and protocol == 0 and kind & 15 == 2)
                allowed = allowed or (raw_capture and family in (2,17) and kind & 15 == 3
                                      and (family == 17 or protocol == 255))
                allowed = allowed and kind & 15 != 1
                assert denied is (not allowed)


def test_raw_capture_cannot_be_selected_without_gateway_route_mode():
    with pytest.raises(ValueError, match='isolated_gateway_mode'):
        module._build_seccomp_filter(None, None, raw_capture=True)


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
        'readonly_mount': True, 'readonly_open_errno': errno.EROFS,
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
        environment = dict(options['env'])
        fixture = Path(environment.pop('UPTIP_UDP_READONLY_PROBE'))
        assert fixture.read_bytes() == b'uptip-readonly-probe'
        assert fixture.stat().st_uid == os.getuid()
        assert fixture.stat().st_mode & 0o777 == 0o600
        assert environment == module.ENV and options['cwd'] == '/'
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
    ('readonly_mount', False), ('readonly_open_errno', errno.EACCES),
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
