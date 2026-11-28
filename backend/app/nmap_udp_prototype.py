"""Disconnected feasibility probe only. Not a registered scanner or authority.

The default diagnostic has no target, sends no packets and has no production
worker integration. CAP_NET_RAW is namespace-local. Packet sockets stay denied
by default; a separate test-only gateway fixture explicitly selects raw capture.
Nmap/libpcap compatibility is never asserted by this disconnected diagnostic.
"""
import ctypes
import ctypes.util
import errno
import json
import os
import subprocess
import tempfile
from pathlib import Path

from .nmap_adapter import AdapterUnavailable, _no_new_privileges, verify_privileges
from .nikto_network_boundary import NamespaceBoundary, ENV, TOOLS, trusted_tool

EXECUTION_ENABLED = False
NET_RAW = 13

# This fixed child program opens and closes sockets, never sends packets.
PROBE = '''import ctypes,errno,json,os,socket
def readonly_check(path):
 mount_readonly=bool(os.statvfs(path).f_flag & os.ST_RDONLY)
 failure=0
 try:
  fd=os.open(path,os.O_WRONLY);os.close(fd)
 except OSError as error:
  failure=error.errno
 return {'readonly':mount_readonly and failure==errno.EROFS,
         'readonly_mount':mount_readonly,'readonly_open_errno':failure}
def permitted(family,kind,protocol=0):
 try:
  s=socket.socket(family,kind,protocol);s.close();return True
 except OSError as error:
  if error.errno not in (errno.EPERM,errno.EACCES):raise
  return False
status=dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line)
libc=ctypes.CDLL(None,use_errno=True)
escaped=libc.setns(-1,0x40000000)
escape_denied=escaped==-1 and ctypes.get_errno()==errno.EPERM
readonly=readonly_check(os.environ['UPTIP_UDP_READONLY_PROBE'])
print(json.dumps({
 'raw_udp':permitted(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_UDP),
 'raw_icmp':permitted(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP),
 'udp':permitted(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_UDP),
 'raw_tcp':permitted(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_TCP),
 'packet':permitted(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)),
 'ipv6':permitted(socket.AF_INET6,socket.SOCK_DGRAM,socket.IPPROTO_UDP),
 'unix':permitted(socket.AF_UNIX,socket.SOCK_STREAM),
 'caps':{k:int(status[k].strip(),16) for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd')},
 'no_new_privileges':int(status['NoNewPrivs'].strip()),
 'escape_denied':escape_denied,**readonly,
 'network_namespace':os.readlink('/proc/self/ns/net'),
 'user_namespace':os.readlink('/proc/self/ns/user')}))
'''


def _build_seccomp_filter(seccomp, Compare, *, route_lookup=False, raw_capture=False):
    """Compile without loading; permits native policy validation offline."""
    if raw_capture and not route_lookup:
        raise ValueError('raw_capture_requires_isolated_gateway_mode')
    context = seccomp.seccomp_init(0x7fff0000)
    if not context:
        raise OSError('udp_probe_seccomp_failed')
    try:
        def deny(name, *comparisons):
            number = seccomp.seccomp_syscall_resolve_name(name.encode())
            if number < 0 or seccomp.seccomp_rule_add(context, 0x00050000 | errno.EPERM,
                    number, len(comparisons), *comparisons):
                raise OSError('udp_probe_seccomp_failed')

        if route_lookup:
            # Route-lookup fixture variant. AF_PACKET stays denied unless the
            # separate independent-gateway raw capture mode is selected.
            for family in (0, 1, *range(3, 16)):
                deny('socket', Compare(0, 4, family, 0))
            deny('socket', Compare(0, 6, 17 if raw_capture else 16, 0))
            deny('socket', Compare(0, 4, 16, 0), Compare(2, 1, 0, 0))  # NETLINK_ROUTE only.
            if raw_capture:
                # Test-only scanner namespace; independent gateway filters
                # actual packets. Packet sockets are RAW only, never host-wide.
                for kind in (0, 1, 2, *range(4, 16)):
                    deny('socket', Compare(0, 4, 17, 0), Compare(1, 7, 15, kind))
        else:
            deny('socket', Compare(0, 1, 2, 0))  # Only AF_INET, never AF_PACKET.
        # libseccomp rejects multiple comparisons of the same argument in one rule.
        # Deny the complement of {ICMP=1, UDP=17} with separate disjoint rules.
        protocols = range(2, 17) if route_lookup else (0, *range(2, 17))
        for protocol in protocols:
            deny('socket', Compare(0, 4, 2, 0), Compare(2, 4, protocol, 0))
        if route_lookup:
            # libc interface ioctls use AF_INET/SOCK_DGRAM/protocol 0 (UDP).
            # Protocol 0 must not also admit RAW or STREAM sockets.
            for kind in (0, 1, *range(3, 16)):
                deny('socket', Compare(0, 4, 2, 0), Compare(2, 4, 0, 0), Compare(1, 7, 15, kind))
        if raw_capture:
            for protocol in range(18, 255):
                deny('socket', Compare(0, 4, 2, 0), Compare(2, 4, protocol, 0))
            deny('socket', Compare(0, 4, 2, 0), Compare(2, 6, 255, 0))
            for kind in (0, 1, 2, *range(4, 16)):
                deny('socket', Compare(0, 4, 2, 0), Compare(2, 4, 255, 0), Compare(1, 7, 15, kind))
        else:
            deny('socket', Compare(0, 4, 2, 0), Compare(2, 6, 17, 0))
        deny('socket', Compare(1, 7, 15, 1))  # No SOCK_STREAM.
        for name in ('socketpair', 'setns', 'unshare', 'ptrace', 'process_vm_readv',
                     'process_vm_writev', 'pidfd_getfd', 'mount', 'umount2', 'mount_setattr',
                     'fsopen', 'fsmount', 'move_mount', 'open_tree', 'bpf',
                     'io_uring_setup', 'io_uring_enter', 'io_uring_register', 'capset', 'prctl'):
            deny(name)
        return context
    except BaseException:
        seccomp.seccomp_release(context)
        raise


def _prepare_child(fds, *, route_lookup=False, raw_capture=False):
    """Build a child-only hook. Never call it in the worker/parent process."""
    seccomp = ctypes.CDLL(ctypes.util.find_library('seccomp') or 'libseccomp.so.2', use_errno=True)
    seccomp.seccomp_init.restype = ctypes.c_void_p
    seccomp.seccomp_init.argtypes = [ctypes.c_uint32]
    seccomp.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    seccomp.seccomp_load.argtypes = [ctypes.c_void_p]
    seccomp.seccomp_release.argtypes = [ctypes.c_void_p]
    seccomp.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]

    class Compare(ctypes.Structure):
        _fields_ = [('arg', ctypes.c_uint), ('op', ctypes.c_int), ('a', ctypes.c_uint64), ('b', ctypes.c_uint64)]

    def child():
        libc = ctypes.CDLL(None, use_errno=True)
        for fd, kind in zip(fds, (0x10000000, 0x40000000, 0x20000), strict=True):
            if libc.setns(fd, kind):
                raise OSError('udp_probe_namespace_entry_failed')
        for fd in fds:
            os.close(fd)
        # Disable UID-0 capability fixups; retain only namespace-local NET_RAW.
        if libc.prctl(28, 3, 0, 0, 0):
            raise OSError('udp_probe_securebits_failed')
        for cap in range(64):
            if cap != NET_RAW and libc.prctl(24, cap, 0, 0, 0) and ctypes.get_errno() != errno.EINVAL:
                raise OSError('udp_probe_bounding_drop_failed')

        class Header(ctypes.Structure):
            _fields_ = [('version', ctypes.c_uint32), ('pid', ctypes.c_int)]

        class Data(ctypes.Structure):
            _fields_ = [('effective', ctypes.c_uint32), ('permitted', ctypes.c_uint32), ('inheritable', ctypes.c_uint32)]

        values = (Data * 2)()
        values[0] = Data(1 << NET_RAW, 1 << NET_RAW, 1 << NET_RAW)
        if libc.capset(ctypes.byref(Header(0x20080522, 0)), ctypes.byref(values)):
            raise OSError('udp_probe_capability_drop_failed')
        # Preserve this one capability across exec, confined to the new userns.
        if libc.prctl(47, 2, NET_RAW, 0, 0):
            raise OSError('udp_probe_ambient_failed')
        _no_new_privileges()
        context = _build_seccomp_filter(seccomp, Compare, route_lookup=route_lookup, raw_capture=raw_capture)
        try:
            if seccomp.seccomp_load(context):
                raise OSError('udp_probe_seccomp_failed')
        finally:
            seccomp.seccomp_release(context)

    return child


class DisconnectedUdpProbeBoundary(NamespaceBoundary):
    def firewall_rules(self, target, port):
        if target is not None or port is not None:
            raise AdapterUnavailable('udp_prototype_disconnected_only')
        return super().firewall_rules(None, None)

    def launch_context(self, plan):
        if plan is not None or not self.enforced or self._endpoint != (None, None) or self._slirp is not None:
            raise AdapterUnavailable('udp_prototype_disconnected_only')
        return self._fds, _prepare_child(self._fds)


def run_disconnected_probe():
    """Explicit local acceptance only. No Nmap, target or database access."""
    if os.environ.get('UPTIP_UDP_PROTOTYPE_TEST') != '1':
        raise AdapterUnavailable('udp_prototype_explicit_opt_in_required')
    verify_privileges()
    before = {name: os.readlink('/proc/self/ns/' + name) for name in ('net', 'user')}
    python = trusted_tool(TOOLS['python'])
    boundary = DisconnectedUdpProbeBoundary()
    # A parent-owned, writable fixture avoids unmapped host-root ownership
    # returning EACCES before the mount's EROFS protection can be tested.
    with tempfile.TemporaryDirectory(prefix='uptip-udp-readonly-') as directory:
        fixture = Path(directory) / 'probe'
        fixture.write_bytes(b'uptip-readonly-probe')
        fixture.chmod(0o600)
        with fixture.open('r+b'):
            pass  # Verify parent writability; no bytes are changed.
        with boundary.restrict(None, None):
            fds, child = boundary.launch_context(None)
            result = subprocess.run([python, '-I', '-c', PROBE], pass_fds=fds,
                preexec_fn=child, env={**ENV, 'UPTIP_UDP_READONLY_PROBE': str(fixture)},
                cwd='/', capture_output=True, timeout=10, check=True)
            if len(result.stdout) > 4096:
                raise AdapterUnavailable('udp_probe_output_invalid')
            report = json.loads(result.stdout)
        if fixture.read_bytes() != b'uptip-readonly-probe':
            raise AdapterUnavailable('udp_probe_readonly_fixture_changed')
    verify_privileges()
    if any(os.readlink('/proc/self/ns/' + name) != value for name, value in before.items()):
        raise AdapterUnavailable('udp_probe_parent_namespace_changed')
    if (report.get('caps') != {name: 1 << NET_RAW for name in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd')}
            or report.get('no_new_privileges') != 1
            or report.get('readonly_mount') is not True
            or report.get('readonly_open_errno') != errno.EROFS
            or any(report.get(name) is not True for name in ('raw_udp','raw_icmp','udp','escape_denied','readonly'))
            or any(report.get(name) is not False for name in ('raw_tcp','packet','ipv6','unix'))
            or report.get('network_namespace') == before['net']
            or report.get('user_namespace') == before['user']):
        raise AdapterUnavailable('udp_probe_guarantees_unverified')
    return {**report, 'execution_enabled': False, 'parent_unchanged': True,
            'nmap_udp_compatibility': 'unverified', 'endpoint_containment': 'unverified'}
