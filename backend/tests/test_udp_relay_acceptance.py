"""Separate Kali-only live relay acceptance against this machine's own listeners.

Never imports operational database settings or accepts an external target. The
operator must explicitly name an address locally bindable by this process.
"""
import json
import os
import selectors
import socket
import subprocess
import threading

import pytest

from app.nikto_network_boundary import ENV, TOOLS, trusted_tool
from app.nmap_adapter import AdapterConfig, NmapAdapter, verify_privileges
from app.udp_network_boundary import UdpNetworkBoundary

PORT = 53999
OTHER_PORT = 53998

# All transmitted IP destinations are the explicitly opted-in local machine.
# Both actual sending paths must be filtered, not just socket protocol numbers.
PROBES = r'''
import ctypes,errno,json,os,socket,struct
status=dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line)
assert all(int(status[k].strip(),16)==8192 for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
assert status['NoNewPrivs'].strip()=='1' and os.statvfs('/').f_flag & os.ST_RDONLY
libc=ctypes.CDLL(None,use_errno=True)
assert libc.setns(-1,0x40000000)==-1 and ctypes.get_errno()==errno.EPERM
source='198.18.0.2'
def checksum(data):
 if len(data)%2:data+=b'\x00'
 value=sum(struct.unpack('!'+str(len(data)//2)+'H',data))
 while value>>16:value=(value&65535)+(value>>16)
 return (~value)&65535
def packet(port,payload):
 udp=struct.pack('!HHHH',54999,port,8+len(payload),0)+payload
 header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),1234,0,64,17,0,socket.inet_aton(source),socket.inet_aton(TARGET))
 return header[:10]+struct.pack('!H',checksum(header))+header[12:]+udp
raw=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)
link=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x800));link.bind(('scan0',0))
reply=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_UDP);reply.bind((source,54999));reply.settimeout(3)
wire=bytes.fromhex('0255000000010255000000020800')
raw.sendto(packet(53999,b'ALLOW-RAW'),(TARGET,0));assert reply.recvfrom(512)[0]==b'UPTIP-UDP-RELAY'
link.send(wire+packet(53999,b'ALLOW-PACKET'));assert reply.recvfrom(512)[0]==b'UPTIP-UDP-RELAY'
raw.sendto(packet(53998,b'FORBIDDEN-RAW'),(TARGET,0))
link.send(wire+packet(53998,b'FORBIDDEN-PACKET'))
raw.close();link.close();reply.close()
print(json.dumps({'raw_ip':True,'packet':True,'child_security':True}))
'''


class LocalRelayNmap(NmapAdapter):
    def __init__(self, config, boundary, target):
        super().__init__(config);self.boundary=boundary;self.target=target
    def validate_execution_plan(self,plan):
        return plan=={'target':self.target,'ports':[PORT],'purpose':'local_relay_acceptance_only'}
    def environment(self):return ENV
    def launch_context(self,plan,version_probe):return self.boundary.launch_context({'target':self.target,'ports':[PORT]})
    def command(self,plan,version_probe):
        if version_probe:return [self.config.executable,'--version']
        assert self.validate_execution_plan(plan)
        return [self.config.executable,'--privileged','--send-ip','-sU','-Pn','-n',
                '-p',str(PORT),'--max-retries','0','--max-rate','2','--host-timeout','10s','-oX','-',self.target]


def test_kali_udp_live_relay_acceptance():
    if os.environ.get('UPTIP_UDP_RELAY_TEST')!='1':
        pytest.skip('Explicit local-only Kali live UDP relay acceptance required')
    target=os.environ['UPTIP_AUTHORIZED_TEST_IPV4']
    assert str(socket.inet_ntoa(socket.inet_aton(target)))==target
    verify_privileges()
    sockets=[];counts={'allowed':0,'forbidden':0};stop=threading.Event()
    try:
        # Binding without FREEBIND or transparent options prevents an external
        # phone/public target being substituted into this acceptance harness.
        for port in (PORT,OTHER_PORT):
            s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM,socket.IPPROTO_UDP)
            sockets.append(s);s.bind((target,port));s.setblocking(False)
        def serve():
            with selectors.DefaultSelector() as selector:
                for s in sockets:selector.register(s,selectors.EVENT_READ)
                while not stop.is_set():
                    for key,_ in selector.select(.05):
                        data,peer=key.fileobj.recvfrom(2048)
                        if key.fileobj.getsockname()[1]==OTHER_PORT:counts['forbidden']+=1
                        else:
                            counts['allowed']+=1;key.fileobj.sendto(b'UPTIP-UDP-RELAY',peer)
        server=threading.Thread(target=serve,daemon=True);server.start()
        config=AdapterConfig(os.environ['UPTIP_TEST_NMAP_EXECUTABLE'],os.environ['UPTIP_TEST_NMAP_SHA256'],
                             os.environ['UPTIP_TEST_NMAP_VERSION'],20,1024*1024,1)
        before={kind:os.readlink('/proc/self/ns/'+kind) for kind in ('net','user')}
        boundary=UdpNetworkBoundary()
        with boundary.restrict(target,[PORT]):
            adapter=LocalRelayNmap(config,boundary,target);adapter.verify()
            fds,child=boundary.launch_context({'target':target,'ports':[PORT]})
            response=subprocess.run([trusted_tool(TOOLS['python']),'-I','-c','TARGET='+repr(target)+'\n'+PROBES],
                pass_fds=fds,preexec_fn=child,env=ENV,cwd='/',capture_output=True,timeout=10,check=True)
            assert json.loads(response.stdout)=={'raw_ip':True,'packet':True,'child_security':True}
            result=adapter.run({'target':target,'ports':[PORT],'purpose':'local_relay_acceptance_only'},
                               safe=lambda:boundary.enforced and server.is_alive(),launched=lambda _:None)
            assert result.terminated and not result.partial and result.exit_code==0, result.stderr[:512]
            import xml.etree.ElementTree as ET
            root=ET.fromstring(result.stdout)
            assert root.find('runstats/finished').get('exit')=='success'
            assert root.find('host/address').get('addr')==target
            port=root.find('host/ports/port')
            assert port.get('protocol')=='udp' and port.get('portid')==str(PORT)
            assert port.find('state').get('state')=='open'
            # Allow any queued prohibited datagrams to reach the local listener
            # before checking its negative control; all waits are bounded.
            stop.wait(.2)
        assert not boundary.enforced and not boundary.poisoned
        assert counts['allowed']>=3 and counts['forbidden']==0
        assert all(os.readlink('/proc/self/ns/'+k)==v for k,v in before.items())
        verify_privileges()
        print(json.dumps({'live_relay':'passed','nmap_local_listener':'passed',
                          'forbidden_port_deliveries':counts['forbidden'],'production_activation_changed':False}))
    finally:
        stop.set()
        if 'server' in locals():server.join(timeout=2)
        for s in sockets:s.close()
