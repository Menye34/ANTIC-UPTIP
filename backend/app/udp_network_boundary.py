"""Independent UDP gateway. The scanner never owns the relay's firewall.

Only new private namespaces are configured. No worker namespace entry, host
firewall mutation, privileged service, DNS resolution or analyst shell command.
Live relay acceptance is separate from the isolated gateway fixture acceptance.
"""
from contextlib import contextmanager
from ipaddress import IPv4Address, IPv4Network
import json
import logging
import os
import selectors
import subprocess
import time

from .nikto_network_boundary import ENV, HOLDER, TOOLS, trusted_tool, read_ready
from .nmap_adapter import AdapterUnavailable, NmapAdapter, verify_privileges, process_identity, _no_new_privileges
from .nmap_udp_prototype import _prepare_child

LOG = logging.getLogger(__name__)


def endpoint(target, ports):
    address = IPv4Address(target)
    if (type(target) is not str or str(address) != target or address.is_loopback
            or address.is_multicast or address.is_unspecified or int(address) == 0xffffffff
            or address in IPv4Network('198.18.0.0/30') or address in IPv4Network('10.0.2.0/24')
            or not isinstance(ports, (tuple, list)) or not 1 <= len(ports) <= 16
            or any(type(p) is not int or not 1 <= p <= 65535 for p in ports)
            or len(set(ports)) != len(ports)):
        raise ValueError('udp_gateway_endpoint_invalid')
    return target, tuple(sorted(ports))


def rules(target, ports):
    """Validate before interpolation; early ingress precedes IP defragmentation."""
    target, ports = endpoint(target, ports)
    port_set = '{ ' + ', '.join(map(str, ports)) + ' }'
    return f'''table netdev uptip_ingress {{
chain scanner_ingress {{
type filter hook ingress device "fromscan" priority -500; policy drop;
ether type != ip counter drop
ip frag-off & 0x3fff != 0 counter drop
ip hdrlength != 5 counter drop
ip length > 1200 counter drop
ip saddr != 198.18.0.2 counter drop
ip daddr != {target} counter drop
ip protocol != udp counter drop
udp dport != {port_set} counter drop
limit rate over 10/second burst 10 packets counter drop
counter accept
}}
}}
table inet uptip_forward {{
chain input {{ type filter hook input priority 0; policy drop; }}
chain output {{ type filter hook output priority 0; policy drop; }}
chain forward {{
type filter hook forward priority 0; policy drop;
iifname "fromscan" oifname "tap0" ip saddr 198.18.0.2 ip daddr {target} ip protocol udp udp dport {port_set} ct state new,established counter accept
iifname "tap0" oifname "fromscan" ip saddr {target} ip daddr 198.18.0.2 ip protocol udp udp sport {port_set} ct state established counter accept
iifname "tap0" oifname "fromscan" ip saddr {target} ip daddr 198.18.0.2 ip protocol icmp icmp type destination-unreachable ct state related counter accept
counter drop
}}
}}
table ip uptip_nat {{
chain postrouting {{ type nat hook postrouting priority srcnat; policy accept;
oifname "tap0" ip saddr 198.18.0.2 ip daddr {target} ip protocol udp udp dport {port_set} masquerade
}}
}}
'''


SETUP = r'''
import ctypes,json,os,selectors,subprocess,sys
tools=CONFIG['tools'];scanner=None;stage='scanner_holder'
def command(argv,**kw):return subprocess.run(argv,env=CONFIG['env'],capture_output=True,timeout=5,check=True,**kw)
def ip(*a):return command([tools['ip'],*a])
def inside(*a):return command([tools['nsenter'],'--net=/proc/'+str(scanner.pid)+'/ns/net','--',tools['ip'],*a])
try:
 scanner=subprocess.Popen([tools['unshare'],'--net','--mount',tools['python'],'-I','-c',CONFIG['holder']],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=CONFIG['env'])
 with selectors.DefaultSelector() as s:
  s.register(scanner.stdout,selectors.EVENT_READ)
  if not s.select(5) or scanner.stdout.readline().strip()!=str(scanner.pid).encode():raise RuntimeError('holder_ready')
 stage='veth_topology'
 ip('link','add','fromscan','type','veth','peer','name','scan0');ip('link','set','scan0','netns',str(scanner.pid))
 ip('link','set','fromscan','address','02:55:00:00:00:01');ip('addr','add','198.18.0.1/30','dev','fromscan');ip('link','set','fromscan','up')
 inside('link','set','scan0','address','02:55:00:00:00:02');inside('addr','add','198.18.0.2/30','dev','scan0');inside('link','set','scan0','up');inside('link','set','lo','up')
 inside('route','add','default','via','198.18.0.1','dev','scan0')
 inside('neigh','replace','198.18.0.1','lladdr','02:55:00:00:00:01','nud','permanent','dev','scan0')
 ip('neigh','replace','198.18.0.2','lladdr','02:55:00:00:00:02','nud','permanent','dev','fromscan')
 stage='gateway_forwarding'
 for name,value in [('ip_forward','1'),('conf/all/rp_filter','0'),('conf/fromscan/rp_filter','0')]:
  with open('/proc/sys/net/ipv4/'+name,'w') as f:f.write(value)
 stage='gateway_firewall';command([tools['nft'],'-f','-'],input=CONFIG['rules'].encode())
 print(json.dumps({'relay_required':True,'scanner':scanner.pid}),flush=True)
 stage='relay_handshake'
 with selectors.DefaultSelector() as s:
  s.register(sys.stdin,selectors.EVENT_READ)
  if not s.select(10) or sys.stdin.readline().strip()!='relay_ready':raise RuntimeError('relay_not_ready')
 stage='network_identity'
 if {x['ifname'] for x in json.loads(ip('-j','link','show').stdout)}!={'lo','fromscan','tap0'}:raise RuntimeError('interfaces')
 if {x['ifname'] for x in json.loads(inside('-j','link','show').stdout)}!={'lo','scan0'}:raise RuntimeError('scanner_interfaces')
 addresses=json.loads(ip('-j','-4','addr','show','dev','tap0').stdout)
 if [a['local'] for d in addresses for a in d['addr_info']]!=['10.0.2.100']:raise RuntimeError('relay_address')
 routes=json.loads(ip('-j','-4','route','show','default').stdout)
 if len(routes)!=1 or routes[0].get('gateway')!='10.0.2.2' or routes[0].get('dev')!='tap0':raise RuntimeError('relay_route')
 stage='readonly_gateway';exec(CONFIG['readonly'])
 print(json.dumps({'ready':True,'scanner':scanner.pid}),flush=True)
 # No post-initialization configuration RPC. EOF means teardown.
 if sys.stdin.buffer.read(1):raise RuntimeError('invalid_control')
except BaseException as error:
 print(json.dumps({'error':stage,'exit':getattr(error,'returncode',None),'errno':getattr(error,'errno',None)}),flush=True)
 raise SystemExit(1)
finally:
 if scanner is not None:
  if scanner.stdin:scanner.stdin.close()
  try:scanner.wait(timeout=2)
  except subprocess.TimeoutExpired:scanner.kill();scanner.wait(timeout=2)
'''


def message(process, timeout=30):
    data = bytearray(); deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while b'\n' not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise AdapterUnavailable('udp_gateway_handshake_timeout')
            chunk = os.read(process.stdout.fileno(), 2048 - len(data))
            if not chunk: raise AdapterUnavailable('udp_gateway_handshake_eof')
            data.extend(chunk)
            if len(data) >= 2048: raise AdapterUnavailable('udp_gateway_handshake_limit')
    value = json.loads(data)
    if not isinstance(value, dict): raise AdapterUnavailable('udp_gateway_handshake_invalid')
    if 'error' in value:
        allowed = {'scanner_holder','veth_topology','gateway_forwarding','gateway_firewall',
                   'relay_handshake','network_identity','readonly_gateway'}
        stage = value['error'] if value['error'] in allowed else 'unverified'
        code = value.get('exit'); number = value.get('errno')
        LOG.warning('udp_gateway_setup_failed stage=%s exit=%s errno=%s', stage,
                    code if type(code) is int else None, number if type(number) is int else None)
        raise AdapterUnavailable('udp_gateway_setup_failed')
    return value


class UdpNetworkBoundary:
    def __init__(self):
        self.process = self.relay = None
        self.fds = (); self.identities = {}; self._endpoint = None; self.poisoned = False

    @property
    def enforced(self):
        try:
            return bool(self._endpoint and self.process.poll() is None and self.relay.poll() is None
                        and all(process_identity(pid) == identity for pid, identity in self.identities.items()))
        except (OSError, ValueError, AttributeError): return False

    @contextmanager
    def restrict(self, target, ports):
        if self.process is not None or self.poisoned: raise AdapterUnavailable('udp_gateway_not_reusable')
        checked_endpoint = endpoint(target, ports)
        verify_privileges()
        before = {kind: os.readlink('/proc/self/ns/' + kind) for kind in ('user','net')}
        tools = {name: trusted_tool(path) for name, path in TOOLS.items()}
        tools['ip'] = trusted_tool('/usr/sbin/ip')
        config = {'tools':tools,'env':ENV,'rules':rules(target,ports),'holder':HOLDER,
                  'readonly':HOLDER.split('print(os.getpid(),flush=True)')[0]}
        try:
            self.process = subprocess.Popen([tools['unshare'],'--user','--map-root-user','--net','--mount',
                tools['python'],'-I','-c','CONFIG='+repr(config)+'\n'+SETUP], env=ENV,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                start_new_session=True, preexec_fn=_no_new_privileges)
            first = message(self.process)
            if first.get('relay_required') is not True or type(first.get('scanner')) is not int:
                raise AdapterUnavailable('udp_gateway_identity_invalid')
            scanner = first['scanner']
            pids = (self.process.pid, scanner)
            user = os.readlink(f'/proc/{self.process.pid}/ns/user')
            networks = [os.readlink(f'/proc/{pid}/ns/net') for pid in pids]
            if (user == before['user'] or len(set(networks)) != 2 or before['net'] in networks
                    or os.readlink(f'/proc/{scanner}/ns/user') != user):
                raise AdapterUnavailable('udp_gateway_identity_invalid')
            self.identities = {pid:process_identity(pid) for pid in pids}
            for kind in ('user','net','mnt'):
                self.fds += (os.open(f'/proc/{scanner}/ns/{kind}', os.O_RDONLY | os.O_CLOEXEC),)
            read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
            try:
                self.relay = subprocess.Popen([tools['slirp'],'--configure','--disable-host-loopback',
                    '--enable-sandbox','--enable-seccomp',f'--ready-fd={write_fd}',str(self.process.pid),'tap0'],
                    pass_fds=(write_fd,), env=ENV, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
                    preexec_fn=_no_new_privileges)
                os.close(write_fd); write_fd = None
                if read_ready(read_fd, self.relay) != b'1': raise AdapterUnavailable('udp_relay_not_ready')
            finally:
                os.close(read_fd)
                if write_fd is not None: os.close(write_fd)
            self.process.stdin.write(b'relay_ready\n'); self.process.stdin.flush()
            last = message(self.process)
            if last != {'ready':True,'scanner':scanner}: raise AdapterUnavailable('udp_gateway_identity_invalid')
            self._endpoint = checked_endpoint
            if not self.enforced: raise AdapterUnavailable('udp_gateway_not_enforced')
            yield self
        finally:
            self._endpoint = None
            for process in (self.relay, self.process):
                if process is None: continue
                if process is self.process and process.stdin:
                    try: process.stdin.close()
                    except OSError: pass
                    try: process.wait(timeout=5)
                    except subprocess.TimeoutExpired: pass
                if not NmapAdapter._stop(process): self.poisoned = True
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream and not stream.closed: stream.close()
            for fd in self.fds: os.close(fd)
            self.fds = (); self.process = self.relay = None; self.identities = {}
            verify_privileges()
            if any(os.readlink('/proc/self/ns/'+kind) != value for kind,value in before.items()):
                self.poisoned = True
            if self.poisoned: raise AdapterUnavailable('udp_gateway_cleanup_unverified')

    def launch_context(self, plan):
        if not self.enforced or endpoint(plan['target'],plan['ports']) != self._endpoint:
            raise AdapterUnavailable('udp_gateway_required')
        return self.fds, _prepare_child(self.fds, route_lookup=True, raw_capture=True)
