"""Real child seccomp/JVM regression checks; no namespace or target access."""
import ctypes
import ctypes.util
import errno
import json
import resource
import shutil
import socket
import subprocess
import sys

import pytest

from app.nikto_network_boundary import NamespaceBoundary
from app.zap_network_boundary import ZapNetworkBoundary
from app.zap_runtime import PROGRAM


class Compare(ctypes.Structure):
    _fields_ = [('arg', ctypes.c_uint), ('op', ctypes.c_int),
                ('a', ctypes.c_uint64), ('b', ctypes.c_uint64)]


def install_filter(zap):
    """Apply the production socketpair rules only in an expendable child."""
    lib = ctypes.CDLL(ctypes.util.find_library('seccomp'), use_errno=True)
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    libc = ctypes.CDLL(None, use_errno=True)
    assert libc.prctl(38, 1, 0, 0, 0) == 0
    context = lib.seccomp_init(0x7fff0000)
    assert context
    def rule(name, *comparisons):
        number = lib.seccomp_syscall_resolve_name(name.encode())
        assert number >= 0
        assert lib.seccomp_rule_add(context, 0x00050000 | errno.EPERM,
                                    number, len(comparisons), *comparisons) == 0
    try:
        boundary = ZapNetworkBoundary() if zap else NamespaceBoundary()
        boundary.socketpair_rules(rule, Compare)
        # Same AF_UNIX socket denial as the inherited production filter.
        rule('socket', Compare(0, 4, socket.AF_UNIX, 0))
        assert lib.seccomp_load(context) == 0
    finally:
        lib.seccomp_release(context)


def available():
    if sys.platform != 'linux' or not ctypes.util.find_library('seccomp'):
        pytest.skip('Linux libseccomp required for real child filter test')


@pytest.mark.parametrize('zap', [False, True])
def test_real_socketpair_filter_preserves_host_ipc_denial(zap):
    available()
    code = '''
import socket,json
result={}
for label,kind in [('stream',socket.SOCK_STREAM),('flags',socket.SOCK_STREAM|socket.SOCK_CLOEXEC|socket.SOCK_NONBLOCK),('datagram',socket.SOCK_DGRAM),('seqpacket',socket.SOCK_SEQPACKET)]:
 try:
  a,b=socket.socketpair(socket.AF_UNIX,kind,0);a.close();b.close();result[label]=True
 except PermissionError:result[label]=False
for label,family,protocol in [('domain',socket.AF_INET,0),('protocol',socket.AF_UNIX,1)]:
 try:
  a,b=socket.socketpair(family,socket.SOCK_STREAM,protocol);a.close();b.close();result[label]=True
 except PermissionError:result[label]=False
try:socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
except PermissionError:result['host_ipc']=False
else:result['host_ipc']=True
print(json.dumps(result))
'''
    result = subprocess.run([sys.executable, '-I', '-c', code],
                            preexec_fn=lambda: install_filter(zap),
                            capture_output=True, check=True, timeout=10)
    assert json.loads(result.stdout) == dict(stream=zap, flags=zap,
                                            datagram=False, seqpacket=False, host_ipc=False,
                                            domain=False, protocol=False)


def test_real_java_nio_initialization_under_bounded_memory(tmp_path):
    available()
    java = shutil.which('java')
    if not java:
        pytest.skip('JDK required for real Java NIO regression')
    modules = subprocess.run([java, '--list-modules'], capture_output=True, check=True, timeout=10)
    if b'jdk.compiler@' not in modules.stdout:
        pytest.skip('JDK compiler module required for real Java NIO regression')
    path = tmp_path / 'NioInit.java'
    path.write_text('public class NioInit { public static void main(String[] args) throws Exception { Class.forName("sun.nio.ch.UnixDispatcher"); System.out.println("NIO_READY"); } }')
    subprocess.run([java, '--module', 'jdk.compiler/com.sun.tools.javac.Main', str(path)],
                   capture_output=True, check=True, timeout=30)
    # Read the actual fixed JVM options rather than duplicating them here.
    import ast
    program = ast.parse(PROGRAM)
    assignment = next(node for node in ast.walk(program) if isinstance(node, ast.Assign)
                      and any(isinstance(t, ast.Name) and t.id == 'argv' for t in node.targets))
    options = []
    for element in assignment.value.elts[1:]:
        if isinstance(element, ast.Constant) and isinstance(element.value, str):
            if element.value == '-jar':break
            options.append(element.value)
    def prepare(zap):
        resource.setrlimit(resource.RLIMIT_AS, (3*1024**3, 3*1024**3))
        install_filter(zap)
    argv = [java, *options, '-cp', str(tmp_path), 'NioInit']
    denied = subprocess.run(argv, preexec_fn=lambda: prepare(False), capture_output=True, timeout=30)
    assert denied.returncode != 0 and b'Operation not permitted' in denied.stderr
    allowed = subprocess.run(argv, preexec_fn=lambda: prepare(True), capture_output=True, timeout=30)
    assert allowed.returncode == 0, allowed.stderr[-2000:]
    assert allowed.stdout.strip() == b'NIO_READY'


def test_diagnostic_flags_accept_only_fixed_codes():
    from types import SimpleNamespace
    from app.zap_adapter import ZapRuntimeUnavailable
    value = dict(stage='api_ready', reason='runtime_permission_denied', java_exit=1,
                 failure_flags=['jvm_memory_limit', 'runtime_permission_denied'])
    diagnostic=ZapRuntimeUnavailable(SimpleNamespace(stderr=json.dumps(value).encode())).diagnostic
    assert all(diagnostic[k]==v for k,v in value.items())
    value['failure_flags'] = ['PRIVATE HELPER OUTPUT']
    result = ZapRuntimeUnavailable(SimpleNamespace(stderr=json.dumps(value).encode())).diagnostic
    assert 'failure_flags' not in result
    assert 'PRIVATE' not in json.dumps(result)
