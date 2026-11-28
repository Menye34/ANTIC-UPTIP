"""Explicit isolated acceptance harness, never imported by the worker or API.

The only target is a temporary listener on this fixture's own loopback device.
No slirp process, host interface, database, service registration or authorization
record is involved. A negative compatibility result never enables dispatch.
"""
from contextlib import contextmanager
import json
import os
import subprocess

from app.nmap_adapter import AdapterUnavailable, NmapAdapter, verify_privileges
from app.nikto_network_boundary import ENV, TOOLS, trusted_tool, read_ready
from app.nmap_udp_prototype import DisconnectedUdpProbeBoundary, _prepare_child

PORT = 53999
TARGET = '127.0.0.1'
PLAN = {'target': TARGET, 'port': PORT, 'purpose': 'isolated_loopback_fixture_only'}

LOOPBACK_UP = '''import fcntl,json,os,socket,struct
assert {name for _,name in socket.if_nameindex()}=={'lo'}
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
flags=struct.unpack('16sh',fcntl.ioctl(s,0x8913,struct.pack('16sh',b'lo',0))[:18])[1]
fcntl.ioctl(s,0x8914,struct.pack('16sh',b'lo',flags|1))
s.close()
print(json.dumps({'namespace':os.readlink('/proc/self/ns/net'),'interfaces':['lo']}))
'''

LISTENER = '''import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_UDP)
s.bind(('127.0.0.1',53999));s.settimeout(.25)
print('ready',flush=True)
deadline=time.monotonic()+30
while time.monotonic()<deadline:
 try:
  data,peer=s.recvfrom(2048)
  if peer[0]=='127.0.0.1':s.sendto(b'UPTIP isolated UDP fixture',peer)
 except socket.timeout:pass
s.close()
'''

# Route mutation is attempted only in the disposable fixture namespace, never
# on the host. It MUST return EPERM before Nmap can run. No extra cap is granted.
ROUTE_PROBE = '''import errno,json,socket,struct
assert socket.if_indextoname(1)=='lo','interface lookup failed'
s=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,socket.NETLINK_ROUTE)
s.bind((0,0));s.settimeout(2)
def message(kind,flags,seq,body):
 return struct.pack('=IHHII',16+len(body),kind,flags,seq,0)+body
route=struct.pack('=BBBBBBBBI',socket.AF_INET,32,0,0,254,4,0,1,0)
destination=struct.pack('=HH4s',8,1,socket.inet_aton('127.0.0.1'))
s.sendto(message(26,1,1,route+destination),(0,0))
reply=s.recv(8192)
length,kind,flags,seq,pid=struct.unpack_from('=IHHII',reply)
assert length<=len(reply) and kind==24 and seq==1,'route lookup failed'
blackhole=struct.pack('=BBBBBBBBI',socket.AF_INET,32,0,0,254,4,0,6,0)
destination=struct.pack('=HH4s',8,1,socket.inet_aton('198.18.0.1'))
s.sendto(message(24,0x605,2,blackhole+destination),(0,0))
reply=s.recv(8192)
length,kind,flags,seq,pid=struct.unpack_from('=IHHII',reply)
assert length<=len(reply) and kind==2 and seq==2,'route mutation result unverified'
error=struct.unpack_from('=i',reply,16)[0]
assert error==-errno.EPERM,'route mutation was not permission-denied'
s.close()
print(json.dumps({'route_lookup':True,'route_mutation_denied':True,'interface_lookup':True}))
'''


class LoopbackFixtureBoundary(DisconnectedUdpProbeBoundary):
    def launch_context(self, plan):
        super().launch_context(plan)  # Preserve active/disconnected checks.
        return self._fds, _prepare_child(self._fds, route_lookup=True)

    def firewall_rules(self, target, port):
        if target is not None or port is not None:
            raise AdapterUnavailable('udp_fixture_external_endpoint_forbidden')
        # Only the private loopback fixture. Never applied to a host namespace.
        return '''table inet uptip {
chain input { type filter hook input priority 0; policy drop;
meta nfproto ipv6 drop;
iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 udp dport 53999 accept;
iifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 udp sport 53999 accept; }
chain output { type filter hook output priority 0; policy drop;
meta nfproto ipv6 drop;
oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 udp dport 53999 accept;
oifname "lo" ip saddr 127.0.0.1 ip daddr 127.0.0.1 udp sport 53999 accept; }
chain forward { type filter hook forward priority 0; policy drop; }
}
'''


class LoopbackNmapAdapter(NmapAdapter):
    def __init__(self, config, boundary):
        if config.timeout > 20 or config.output_limit > 1024 * 1024:
            raise AdapterUnavailable('udp_fixture_limits_invalid')
        super().__init__(config)
        self.boundary = boundary

    def validate_execution_plan(self, plan):
        return plan == PLAN

    def environment(self):
        # Privilege selection is fixed by the test argv, never caller env.
        # The original capability-free production adapter is unchanged.
        return {'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C', 'HOME': '/nonexistent'}

    def launch_context(self, plan, version_probe):
        return self.boundary.launch_context(None)

    def command(self, plan, version_probe):
        if version_probe:
            return [self.config.executable, '--version']
        if not self.validate_execution_plan(plan):
            raise AdapterUnavailable('udp_fixture_plan_invalid')
        return [self.config.executable, '--privileged', '--send-ip', '-sU', '-Pn', '-n',
                '-p', str(PORT), '--max-retries', '0', '--max-rate', '2',
                '--host-timeout', '10s', '-oX', '-', TARGET]


def configure_loopback(boundary):
    if not boundary.enforced or boundary._slirp is not None:
        raise AdapterUnavailable('udp_fixture_isolation_required')
    user, network, _ = boundary._fds
    command = [trusted_tool(TOOLS['nsenter']), '--preserve-credentials',
               f'--user=/proc/self/fd/{user}', f'--net=/proc/self/fd/{network}',
               '--', trusted_tool(TOOLS['python']), '-I', '-c', LOOPBACK_UP]
    result = subprocess.run(command, pass_fds=(user, network), env=ENV,
        capture_output=True, timeout=5, check=True)
    report = json.loads(result.stdout)
    expected = os.readlink(f'/proc/{boundary._holder.pid}/ns/net')
    if report != {'namespace': expected, 'interfaces': ['lo']}:
        raise AdapterUnavailable('udp_fixture_network_unverified')


def check_route_access(boundary):
    fds, child = boundary.launch_context(None)
    result = subprocess.run([trusted_tool(TOOLS['python']), '-I', '-c', ROUTE_PROBE],
        pass_fds=fds, preexec_fn=child, env=ENV, cwd='/', capture_output=True, timeout=5, check=True)
    if json.loads(result.stdout) != {'route_lookup': True, 'route_mutation_denied': True, 'interface_lookup': True}:
        raise AdapterUnavailable('udp_fixture_route_safety_unverified')


@contextmanager
def listener(boundary):
    fds, child = boundary.launch_context(None)
    process = subprocess.Popen([trusted_tool(TOOLS['python']), '-I', '-c', LISTENER],
        pass_fds=fds, preexec_fn=child, env=ENV, cwd='/', start_new_session=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        if read_ready(process.stdout.fileno(), process) != b'ready\n':
            raise AdapterUnavailable('udp_fixture_listener_unavailable')
        yield process
    finally:
        stopped = NmapAdapter._stop(process)
        process.stdout.close()
        process.stderr.close()
        if not stopped:
            raise AdapterUnavailable('udp_fixture_listener_cleanup_unverified')


def run_loopback_nmap_probe(config):
    if os.environ.get('UPTIP_UDP_NMAP_FIXTURE_TEST') != '1':
        raise AdapterUnavailable('udp_nmap_fixture_explicit_opt_in_required')
    verify_privileges()
    before = {name: os.readlink('/proc/self/ns/' + name) for name in ('net','user')}
    boundary = LoopbackFixtureBoundary()
    adapter = LoopbackNmapAdapter(config, boundary)
    with boundary.restrict(None, None):
        adapter.verify()  # Pinned binary/hash/version; no target.
        configure_loopback(boundary)
        check_route_access(boundary)
        with listener(boundary) as server:
            outcome = adapter.run(dict(PLAN),
                safe=lambda: boundary.enforced and server.poll() is None, launched=lambda identity: None)
    verify_privileges()
    if any(os.readlink('/proc/self/ns/' + name) != value for name,value in before.items()):
        raise AdapterUnavailable('udp_fixture_parent_namespace_changed')
    return outcome
