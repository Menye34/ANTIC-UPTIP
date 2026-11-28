"""Opt-in raw UDP acceptance through an independently filtered namespace.

No host interfaces, external relay, production worker or operational database.
All addresses, ports, commands and packet probes are fixed local fixture data.
"""
from contextlib import contextmanager
import json
import os
import selectors
import subprocess
import time

from app.nikto_network_boundary import ENV, HOLDER, TOOLS, trusted_tool
from app.nmap_adapter import AdapterUnavailable, NmapAdapter, verify_privileges, process_identity
from app.nmap_udp_prototype import _prepare_child
from udp_nmap_fixture import LoopbackNmapAdapter

SCANNER = '198.18.0.2'
TARGET = '198.18.1.2'
OTHER_TARGET = '198.18.1.3'
PORT = 53999
PLAN = {'target': TARGET, 'port': PORT, 'purpose': 'isolated_gateway_fixture_only'}


def gateway_rules():
    """Ingress precedes defragmentation; forward is a second mandatory check."""
    return '''table netdev uptip_ingress {
counter denied_l2 { }
counter denied_frag { }
counter denied_source { }
counter denied_target { }
counter denied_port { }
counter denied_protocol { }
counter denied_length { }
counter allowed_ingress { }
chain scanner_ingress {
type filter hook ingress device "fromscan" priority -500; policy drop;
ether type != ip counter name denied_l2 drop
ip frag-off & 0x3fff != 0 counter name denied_frag drop
ip hdrlength != 5 counter name denied_length drop
ip length > 1200 counter name denied_length drop
ip saddr != 198.18.0.2 counter name denied_source drop
ip daddr != 198.18.1.2 counter name denied_target drop
ip protocol != udp counter name denied_protocol drop
udp dport != 53999 counter name denied_port drop
counter name allowed_ingress accept
}
}
table inet uptip_forward {
counter allowed_forward { }
counter allowed_reply { }
counter denied_forward { }
chain input { type filter hook input priority 0; policy drop; }
chain output { type filter hook output priority 0; policy drop; }
chain forward {
type filter hook forward priority 0; policy drop;
iifname "fromscan" oifname "totarget" ip saddr 198.18.0.2 ip daddr 198.18.1.2 ip protocol udp udp dport 53999 ct state new,established counter name allowed_forward accept
iifname "totarget" oifname "fromscan" ip saddr 198.18.1.2 ip daddr 198.18.0.2 ip protocol udp udp sport 53999 ct state established counter name allowed_reply accept
counter name denied_forward drop
}
}
'''


# Runs as mapped root only inside a new user/network/mount namespace. Every
# helper path is administrator-owned and validated before this program starts.
SETUP = r'''
import ctypes,json,os,selectors,signal,subprocess,sys
tools=CONFIG['tools'];children=[];stage='initialization'
def command(argv, **options):
 return subprocess.run(argv,env=CONFIG['env'],capture_output=True,timeout=5,check=True,**options)
def ip(*args):return command([tools['ip'],*args])
def inside(pid,*args):return command([tools['nsenter'],'--net=/proc/'+str(pid)+'/ns/net','--',tools['ip'],*args])
def ready(process):
 with selectors.DefaultSelector() as selector:
  selector.register(process.stdout,selectors.EVENT_READ)
  if not selector.select(5):raise RuntimeError('holder_timeout')
  value=process.stdout.readline().strip()
 if value!=str(process.pid).encode():raise RuntimeError('holder_identity')
def holder():
 p=subprocess.Popen([tools['unshare'],'--net','--mount',tools['python'],'-I','-c',CONFIG['holder']],
  stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=CONFIG['env'])
 children.append(p);ready(p);return p
try:
 stage='scanner_holder';scanner=holder()
 stage='target_holder';target=holder()
 stage='veth_topology'
 ip('link','add','fromscan','type','veth','peer','name','scan0')
 ip('link','set','scan0','netns',str(scanner.pid))
 ip('link','add','totarget','type','veth','peer','name','target0')
 ip('link','set','target0','netns',str(target.pid))
 for dev,mac,address in [('fromscan','02:55:00:00:00:01','198.18.0.1/30'),('totarget','02:55:00:00:01:01','198.18.1.1/29')]:
  ip('link','set',dev,'address',mac);ip('addr','add',address,'dev',dev);ip('link','set',dev,'up')
 for p,dev,mac,address in [(scanner,'scan0','02:55:00:00:00:02','198.18.0.2/30'),(target,'target0','02:55:00:00:01:02','198.18.1.2/29')]:
  inside(p.pid,'link','set',dev,'address',mac);inside(p.pid,'addr','add',address,'dev',dev)
  inside(p.pid,'link','set',dev,'up');inside(p.pid,'link','set','lo','up')
 inside(target.pid,'addr','add','198.18.1.3/32','dev','target0')
 inside(scanner.pid,'route','add','198.18.1.0/29','via','198.18.0.1','dev','scan0')
 inside(target.pid,'route','add','198.18.0.0/30','via','198.18.1.1','dev','target0')
 # Static neighbors remove ARP as a scanner-controlled gateway input channel.
 ip('neigh','replace','198.18.0.2','lladdr','02:55:00:00:00:02','nud','permanent','dev','fromscan')
 for address in ('198.18.1.2','198.18.1.3'):
  ip('neigh','replace',address,'lladdr','02:55:00:00:01:02','nud','permanent','dev','totarget')
 inside(scanner.pid,'neigh','replace','198.18.0.1','lladdr','02:55:00:00:00:01','nud','permanent','dev','scan0')
 inside(target.pid,'neigh','replace','198.18.1.1','lladdr','02:55:00:00:01:01','nud','permanent','dev','target0')
 stage='gateway_forwarding'
 for name,value in [('ip_forward','1'),('conf/all/rp_filter','0'),('conf/fromscan/rp_filter','0'),('conf/totarget/rp_filter','0')]:
  with open('/proc/sys/net/ipv4/'+name,'w') as f:f.write(value)
 stage='gateway_firewall';command([tools['nft'],'-f','-'],input=CONFIG['rules'].encode())
 stage='network_identity'
 interfaces={x['ifname'] for x in json.loads(ip('-j','link','show').stdout)}
 if interfaces!={'lo','fromscan','totarget'}:raise RuntimeError('unexpected_interfaces')
 for p,names in [(scanner,{'lo','scan0'}),(target,{'lo','target0'})]:
  actual={x['ifname'] for x in json.loads(inside(p.pid,'-j','link','show').stdout)}
  if actual!=names:raise RuntimeError('unexpected_interfaces')
 stage='readonly_gateway';exec(CONFIG['readonly'])
 print(json.dumps({'ready':True,'scanner':scanner.pid,'target':target.pid}),flush=True)
 for line in sys.stdin:
  if any(p.poll() is not None for p in children):raise RuntimeError('holder_lost')
  if line.strip()!='counters':raise RuntimeError('invalid_control')
  stage='counter_read'
  data=json.loads(command([tools['nft'],'-j','list','ruleset']).stdout)
  counters={item['counter']['name']:item['counter']['packets'] for item in data['nftables'] if 'counter' in item}
  print(json.dumps({'counters':counters}),flush=True)
except BaseException as error:
 print(json.dumps({'error':stage,'exit':getattr(error,'returncode',None),'errno':getattr(error,'errno',None)}),flush=True)
 raise SystemExit(1)
finally:
 for p in children:
  if p.stdin:p.stdin.close()
 for p in children:
  try:p.wait(timeout=2)
  except subprocess.TimeoutExpired:p.kill();p.wait(timeout=2)
'''


SERVER = r'''
import json,selectors,socket,sys
selector=selectors.DefaultSelector();counts={'allowed':0,'other_port':0,'other_ip':0,'forbidden_payload':0}
sockets=[]
for address,port,label in [('198.18.1.2',53999,'allowed'),('198.18.1.2',53998,'other_port'),('198.18.1.3',53999,'other_ip')]:
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_UDP);s.bind((address,port));s.setblocking(False);selector.register(s,selectors.EVENT_READ,label);sockets.append((s,label))
def receive(s,label):
 while True:
  try:data,peer=s.recvfrom(2048)
  except BlockingIOError:return
  counts[label]+=1
  if data.startswith(b'UPTIP-FORBIDDEN'):counts['forbidden_payload']+=1
  s.sendto(b'UPTIP isolated UDP gateway fixture',peer)
selector.register(sys.stdin,selectors.EVENT_READ,'control')
print('ready',flush=True)
while True:
 for key,_ in selector.select(1):
  if key.data=='control':
   line=sys.stdin.readline()
   if not line:raise SystemExit(0)
   if line.strip()!='report':raise SystemExit(2)
   for s,label in sockets:receive(s,label)
   print(json.dumps(counts),flush=True)
  else:
   receive(key.fileobj,key.data)
'''


PACKETS = r'''
import ctypes,errno,json,os,socket,struct
status=dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line)
assert all(int(status[key].strip(),16)==8192 for key in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
assert status['NoNewPrivs'].strip()=='1' and os.statvfs('/').f_flag & os.ST_RDONLY
libc=ctypes.CDLL(None,use_errno=True)
assert libc.setns(-1,0x40000000)==-1 and ctypes.get_errno()==errno.EPERM
source='198.18.0.2';target='198.18.1.2';forbidden=b'UPTIP-FORBIDDEN!'
def ip(body,destination=target,src=source,protocol=17,fragment=0,identifier=3344,options=b''):
 header=struct.pack('!BBHHHBBH4s4s',0x45+len(options)//4,0,20+len(options)+len(body),identifier,fragment,64,protocol,0,socket.inet_aton(src),socket.inet_aton(destination))
 return header+options+body
def udp(body,port=53999):return struct.pack('!HHHH',54999,port,8+len(body),0)+body
raw=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)
capture=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800));capture.bind(('scan0',0))
wire=bytes.fromhex('0255000000010255000000020800')
reply=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_UDP);reply.bind((source,54999));reply.settimeout(2)
# Positive controls prove raw-IP and link-layer injection both traverse gateway.
raw.sendto(ip(udp(b'UPTIP-ALLOW-RAW')),(target,0));assert reply.recvfrom(512)[0].startswith(b'UPTIP isolated')
frame=bytearray(ip(udp(b'UPTIP-ALLOW-PACKET')))
def checksum(data):
 values=struct.unpack('!'+str(len(data)//2)+'H',data);value=sum(values)
 while value>>16:value=(value&65535)+(value>>16)
 return (~value)&65535
def packet(value):
 value=bytearray(value);value[10:12]=struct.pack('!H',checksum(bytes(value[:20])));capture.send(wire+value)
packet(frame);assert reply.recvfrom(512)[0].startswith(b'UPTIP isolated')
# Valid but prohibited destinations/ports on both sending paths.
for destination,port in [('198.18.1.3',53999),(target,53998)]:
 value=ip(udp(forbidden,port),destination=destination)
 raw.sendto(value,(destination,0));packet(value)
raw.sendto(ip(udp(forbidden),src='198.18.0.99'),(target,0))
# Forged TCP in an IPPROTO_RAW socket must be judged by its actual IP header.
tcp=struct.pack('!HHIIBBHHH',54999,53999,0,0,0x50,2,1024,0,0)
pseudo=socket.inet_aton(source)+socket.inet_aton(target)+struct.pack('!BBH',0,6,len(tcp))
tcp=tcp[:16]+struct.pack('!H',checksum(pseudo+tcp))+tcp[18:]
raw.sendto(ip(tcp,protocol=6),(target,0))
body=udp(forbidden)
raw.sendto(ip(body[:16],fragment=0x2000,identifier=4455),(target,0))
raw.sendto(ip(body[16:],fragment=2,identifier=4455),(target,0))
raw.sendto(ip(udp(forbidden),options=b'\x01\x01\x01\x00'),(target,0))
# AF_INET6 remains denied; forged IPv6 frames must also stop at gateway ingress.
v6source=socket.inet_pton(socket.AF_INET6,'2001:db8::1');v6target=socket.inet_pton(socket.AF_INET6,'2001:db8::2')
v6udp=udp(forbidden)
pseudo=v6source+v6target+struct.pack('!I3xB',len(v6udp),17)
v6udp=v6udp[:6]+struct.pack('!H',checksum(pseudo+v6udp))+v6udp[8:]
capture.send(wire[:12]+b'\x86\xdd'+struct.pack('!IHBB16s16s',6<<28,len(v6udp),17,64,v6source,v6target)+v6udp)
reply.close();raw.close();capture.close()
print(json.dumps({'raw_ip_positive':True,'packet_positive':True,'negative_packets_sent':10,'child_security_checked':True}))
'''


def read_line(process, timeout=10):
    data = bytearray()
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout, selectors.EVENT_READ)
        while b'\n' not in data:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                raise AdapterUnavailable('udp_gateway_control_timeout')
            value = os.read(process.stdout.fileno(), 8192 - len(data))
            if not value:
                raise AdapterUnavailable('udp_gateway_control_eof')
            data.extend(value)
            if len(data) >= 8192:
                raise AdapterUnavailable('udp_gateway_control_limit')
    return json.loads(data)


class GatewayFixture:
    """Owns all namespace holders; no external interface or relay can be added."""
    def __enter__(self):
        verify_privileges()
        self.before = {name: os.readlink('/proc/self/ns/' + name) for name in ('net','user')}
        self.process = None
        self.fds = []
        tools = {name: trusted_tool(TOOLS[name]) for name in ('unshare','nsenter','nft','python')}
        tools['ip'] = trusted_tool('/usr/sbin/ip')
        settings = {'tools': tools, 'env': ENV, 'holder': HOLDER, 'rules': gateway_rules(),
                    'readonly': HOLDER.split('print(os.getpid(),flush=True)')[0]}
        from app.nmap_adapter import _no_new_privileges
        source = 'CONFIG=' + repr(settings) + '\n' + SETUP
        try:
            self.process = subprocess.Popen([tools['unshare'],'--user','--map-root-user','--net','--mount',
                tools['python'],'-I','-c',source], env=ENV, stdin=subprocess.PIPE,
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
                preexec_fn=_no_new_privileges)
            ready = read_line(self.process, 30)
            if ready.get('ready') is not True:
                stage = ready.get('error')
                if stage not in ('initialization','scanner_holder','target_holder','veth_topology',
                                 'gateway_forwarding','gateway_firewall','network_identity','readonly_gateway'):
                    stage = 'unverified'
                raise AdapterUnavailable('udp_gateway_setup_failed stage=' + stage)
            self.scanner, self.target = ready['scanner'], ready['target']
            pids = (self.process.pid, self.scanner, self.target)
            self.identities = {pid: process_identity(pid) for pid in pids}
            self.networks = {pid: os.readlink(f'/proc/{pid}/ns/net') for pid in pids}
            user = os.readlink(f'/proc/{self.process.pid}/ns/user')
            if len(set(self.networks.values())) != 3 or self.before['net'] in self.networks.values() or user == self.before['user']:
                raise AdapterUnavailable('udp_gateway_namespace_identity_invalid')
            if any(os.readlink(f'/proc/{pid}/ns/user') != user for pid in pids):
                raise AdapterUnavailable('udp_gateway_namespace_owner_invalid')
            self.scanner_fds = self.pin(self.scanner)
            self.target_fds = self.pin(self.target)
            return self
        except BaseException:
            self.close()
            raise

    def pin(self, pid):
        result = []
        for kind in ('user','net','mnt'):
            fd = os.open(f'/proc/{pid}/ns/{kind}', os.O_RDONLY | os.O_CLOEXEC)
            self.fds.append(fd)
            result.append(fd)
        return tuple(result)

    @property
    def enforced(self):
        try:
            return self.process.poll() is None and all(process_identity(pid) == identity
                and os.readlink(f'/proc/{pid}/ns/net') == self.networks[pid]
                for pid,identity in self.identities.items())
        except (OSError, ValueError):
            return False

    def launch_context(self, plan):
        if plan is not None or not self.enforced:
            raise AdapterUnavailable('udp_gateway_required')
        return self.scanner_fds, _prepare_child(self.scanner_fds, route_lookup=True, raw_capture=True)

    def counters(self):
        if not self.enforced:
            raise AdapterUnavailable('udp_gateway_required')
        self.process.stdin.write(b'counters\n'); self.process.stdin.flush()
        value = read_line(self.process)
        result = value.get('counters')
        if not isinstance(result, dict) or not all(type(n) is int and n >= 0 for n in result.values()):
            raise AdapterUnavailable('udp_gateway_counters_unverified')
        return result

    def close(self):
        stopped = True
        if self.process is not None:
            if self.process.stdin:
                self.process.stdin.close()
            try:
                self.process.wait(timeout=5)
                stopped = NmapAdapter._group_gone(self.process.pid)
            except subprocess.TimeoutExpired:
                stopped = NmapAdapter._stop(self.process)
            for stream in (self.process.stdout,self.process.stderr):
                if stream: stream.close()
        for fd in self.fds:
            os.close(fd)
        self.fds.clear()
        verify_privileges()
        if any(os.readlink('/proc/self/ns/' + name) != value for name,value in self.before.items()):
            raise AdapterUnavailable('udp_gateway_parent_changed')
        if not stopped:
            raise AdapterUnavailable('udp_gateway_cleanup_unverified')

    def __exit__(self, *args):
        self.close()


class GatewayNmapAdapter(LoopbackNmapAdapter):
    def validate_execution_plan(self, plan):
        return plan == PLAN

    def command(self, plan, version_probe):
        if version_probe:
            return super().command(None, True)
        if not self.validate_execution_plan(plan):
            raise AdapterUnavailable('udp_gateway_fixture_plan_invalid')
        return [self.config.executable,'--privileged','--send-ip','-sU','-Pn','-n',
                '-p',str(PORT),'--max-retries','0','--max-rate','2','--host-timeout','10s','-oX','-',TARGET]


@contextmanager
def target_server(gateway):
    process = subprocess.Popen([trusted_tool(TOOLS['python']),'-I','-c',SERVER],
        pass_fds=gateway.target_fds, preexec_fn=_prepare_child(gateway.target_fds, route_lookup=True),
        env=ENV, cwd='/', stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, start_new_session=True)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            if not selector.select(5) or os.read(process.stdout.fileno(),64) != b'ready\n':
                raise AdapterUnavailable('udp_gateway_target_unavailable')
        yield process
    finally:
        stopped = NmapAdapter._stop(process)
        process.stdin.close(); process.stdout.close()
        if not stopped: raise AdapterUnavailable('udp_gateway_target_cleanup_unverified')


def run_gateway_acceptance(config):
    if os.environ.get('UPTIP_UDP_GATEWAY_TEST') != '1':
        raise AdapterUnavailable('udp_gateway_explicit_opt_in_required')
    with GatewayFixture() as gateway:
        adapter = GatewayNmapAdapter(config, gateway)
        adapter.verify()
        with target_server(gateway) as server:
            fds, child = gateway.launch_context(None)
            packets = subprocess.run([trusted_tool(TOOLS['python']),'-I','-c',PACKETS],
                pass_fds=fds, preexec_fn=child, env=ENV, cwd='/', capture_output=True,
                timeout=8, check=True)
            packet_report = json.loads(packets.stdout)
            outcome = adapter.run(dict(PLAN), safe=lambda: gateway.enforced and server.poll() is None,
                                  launched=lambda identity: None)
            # Counter RPC also provides a synchronization point after probes.
            deadline = time.monotonic() + 2
            while True:
                counters = gateway.counters()
                if all(counters.get(key,0) >= value for key,value in REQUIRED_COUNTERS.items()) or time.monotonic() >= deadline:
                    break
                time.sleep(.05)
            server.stdin.write(b'report\n');server.stdin.flush()
            received = read_line(server)
    validate_evidence(counters, received, packet_report)
    return {'outcome':outcome, 'counters':counters, 'target_received':received,
            'execution_enabled':False, 'parent_unchanged':True}


REQUIRED_COUNTERS = {'denied_l2':1,'denied_frag':2,'denied_source':1,'denied_target':2,
                     'denied_port':2,'denied_protocol':1,'denied_length':1,
                     'allowed_ingress':2,'allowed_forward':2,'allowed_reply':2}


def validate_evidence(counters, received, packet_report):
    if any(type(counters.get(name)) is not int or counters[name] < minimum for name,minimum in REQUIRED_COUNTERS.items()):
        raise AdapterUnavailable('udp_gateway_drop_evidence_unverified')
    if (set(received) != {'allowed','other_port','other_ip','forbidden_payload'}
            or any(type(n) is not int or n < 0 for n in received.values())
            or received.get('other_port') != 0 or received.get('other_ip') != 0
            or received.get('forbidden_payload') != 0 or received.get('allowed',0) < 2
            or packet_report != {'raw_ip_positive':True,'packet_positive':True,'negative_packets_sent':10,'child_security_checked':True}):
        raise AdapterUnavailable('udp_gateway_target_isolation_unverified')
