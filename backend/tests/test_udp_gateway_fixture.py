"""Offline negative assertions plus one explicitly opted-in isolated test."""
import ast
from copy import deepcopy
import errno
import builtins
import io
import json
import os
import socket
import struct
import subprocess
import sys
from types import SimpleNamespace

import pytest

from app.nmap_adapter import AdapterConfig, AdapterUnavailable
from app.nmap_udp_prototype import EXECUTION_ENABLED
import udp_gateway_fixture as gate


def config():
    return AdapterConfig('/trusted/nmap','a'*64,'7.99',20,1024*1024,1)


def test_gateway_requires_separate_opt_in_before_any_setup(monkeypatch):
    monkeypatch.delenv('UPTIP_UDP_GATEWAY_TEST', raising=False)
    monkeypatch.setattr(gate,'GatewayFixture',lambda: pytest.fail('must not create namespaces'))
    with pytest.raises(AdapterUnavailable, match='explicit_opt_in'):
        gate.run_gateway_acceptance(config())
    assert EXECUTION_ENABLED is False


@pytest.mark.parametrize('change',[{'target':'127.0.0.1'},{'target':'192.0.2.1'},
    {'port':53},{'purpose':'dispatch'},{'arguments':['--script','all']}])
def test_gateway_fixture_never_accepts_operator_targets_or_arguments(change):
    adapter=gate.GatewayNmapAdapter(config(),None)
    with pytest.raises(AdapterUnavailable,match='plan_invalid'):
        adapter.command({**gate.PLAN,**change},False)


def test_nmap_command_is_fixed_to_private_fixture_and_supervisor_limits():
    adapter=gate.GatewayNmapAdapter(config(),None)
    assert adapter.command(gate.PLAN,False)==['/trusted/nmap','--privileged','--send-ip',
        '-sU','-Pn','-n','-p','53999','--max-retries','0','--max-rate','2',
        '--host-timeout','10s','-oX','-','198.18.1.2']
    assert adapter.command(None,True)==['/trusted/nmap','--version']


def test_gateway_filters_actual_headers_before_reassembly_and_again_at_forward():
    rules=gate.gateway_rules()
    assert 'hook ingress device "fromscan" priority -500; policy drop' in rules
    assert rules.index('ip frag-off & 0x3fff != 0') < rules.index('udp dport != 53999')
    for condition in ('ether type != ip','ip hdrlength != 5','ip length > 1200',
                      'ip saddr != 198.18.0.2','ip daddr != 198.18.1.2',
                      'ip protocol != udp','udp dport != 53999'):
        assert condition in rules
    assert 'iifname "fromscan" oifname "totarget"' in rules
    assert 'ct state established counter name allowed_reply accept' in rules
    assert rules.count('policy drop')==4
    assert 'flowtable' not in rules and 'masquerade' not in rules


def evidence():
    return deepcopy(gate.REQUIRED_COUNTERS), {'allowed':2,'other_ip':0,'other_port':0,'forbidden_payload':0}, {
        'raw_ip_positive':True,'packet_positive':True,'negative_packets_sent':10,'child_security_checked':True}


def test_positive_controls_and_negative_evidence_required_together():
    gate.validate_evidence(*evidence())


@pytest.mark.parametrize('counter',list(gate.REQUIRED_COUNTERS))
def test_missing_drop_or_positive_counter_is_not_containment_acceptance(counter):
    counters,received,packets=evidence()
    counters[counter]-=1
    with pytest.raises(AdapterUnavailable,match='drop_evidence_unverified'):
        gate.validate_evidence(counters,received,packets)


@pytest.mark.parametrize('field',['other_ip','other_port','forbidden_payload'])
def test_any_forbidden_delivery_fails_even_with_expected_drop_counters(field):
    counters,received,packets=evidence();received[field]=1
    with pytest.raises(AdapterUnavailable,match='target_isolation_unverified'):
        gate.validate_evidence(counters,received,packets)


@pytest.mark.parametrize('field',['raw_ip_positive','packet_positive','child_security_checked'])
def test_cannot_ignore_failed_packet_or_privilege_control(field):
    counters,received,packets=evidence();packets[field]=False
    with pytest.raises(AdapterUnavailable,match='target_isolation_unverified'):
        gate.validate_evidence(counters,received,packets)


def test_raw_packet_builder_matches_real_headers_and_checksum():
    functions=[node for node in ast.parse(gate.PACKETS).body if isinstance(node,ast.FunctionDef)]
    frames=[]
    namespace={'socket':socket,'struct':struct,'source':gate.SCANNER,'target':gate.TARGET,
               'wire':bytes.fromhex('0255000000010255000000020800'),
               'capture':SimpleNamespace(send=frames.append)}
    exec(compile(ast.Module(body=functions,type_ignores=[]),'<packet-builders>','exec'),namespace)
    payload=namespace['udp'](b'fixture')
    raw=namespace['ip'](payload)
    assert socket.inet_ntoa(raw[12:16])==gate.SCANNER
    assert socket.inet_ntoa(raw[16:20])==gate.TARGET
    assert raw[9]==17 and struct.unpack('!H',raw[22:24])[0]==gate.PORT
    namespace['packet'](raw)
    assert namespace['checksum'](frames[0][14:34])==0
    fragment=namespace['ip'](payload,fragment=0x2000)
    assert struct.unpack('!H',fragment[6:8])[0]==0x2000


def test_every_embedded_program_is_valid_python_before_kali_execution():
    for source in (gate.SETUP,gate.SERVER,gate.PACKETS):
        compile(source,'<gateway-fixture>','exec')


@pytest.mark.parametrize('fail_setup',[False,True])
def test_setup_topology_cleanup_and_error_paths_without_kernel_mutation(fail_setup,capsys):
    calls=[];children=[];writes={}
    tools={key:'/fixture/'+key for key in ('ip','unshare','nsenter','nft','python')}
    class Process:
        def __init__(self):
            self.pid=2002+len(children);self.stdin=io.BytesIO()
            self.stdout=io.BytesIO(str(self.pid).encode()+b'\n')
            children.append(self)
        def wait(self,timeout):assert self.stdin.closed;return 0
        def poll(self):return None
        def kill(self):pytest.fail('graceful fixture cleanup should succeed')
    def spawn(argv,**kwargs):
        assert argv[:3]==[tools['unshare'],'--net','--mount']
        return Process()
    def run(argv,**kwargs):
        calls.append(argv)
        if fail_setup and argv[:4]==[tools['ip'],'link','add','fromscan']:
            raise subprocess.CalledProcessError(1,argv)
        if argv[0]==tools['nft']:
            return SimpleNamespace(stdout=b'{"nftables": []}')
        if '-j' in argv:
            names=['lo','fromscan','totarget'] if argv[0]==tools['ip'] else (
                ['lo','scan0'] if '--net=/proc/2002/ns/net' in argv else ['lo','target0'])
            return SimpleNamespace(stdout=json.dumps([{'ifname':name} for name in names]).encode())
        return SimpleNamespace(stdout=b'')
    class Selector:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def register(self,*args):pass
        def select(self,*args):return [True]
    class Writable(io.StringIO):
        def __init__(self,path):super().__init__();self.path=path
        def close(self):
            if not self.closed:writes[self.path]=self.getvalue()
            super().close()
    def writable(path,mode):
        assert path.startswith('/proc/sys/net/ipv4/') and mode=='w'
        return Writable(path)
    fake_modules={'subprocess':SimpleNamespace(run=run,Popen=spawn,PIPE=-1,DEVNULL=-3,
        TimeoutExpired=subprocess.TimeoutExpired),
        'selectors':SimpleNamespace(DefaultSelector=Selector,EVENT_READ=1),
        'sys':SimpleNamespace(stdin=io.StringIO('counters\n'))}
    original_import=builtins.__import__
    def imports(name,*args,**kwargs):
        return fake_modules[name] if name in fake_modules else original_import(name,*args,**kwargs)
    namespace={'__builtins__':{**vars(builtins),'__import__':imports},'open':writable,
        'CONFIG':{'tools':tools,'env':{},'holder':'fixture-holder','rules':gate.gateway_rules(),
                  'readonly':'readonly_reached=True'}}
    if fail_setup:
        with pytest.raises(SystemExit):exec(gate.SETUP,namespace)
        assert json.loads(capsys.readouterr().out)['error']=='veth_topology'
        assert not writes
    else:
        exec(gate.SETUP,namespace)
        output=[json.loads(line) for line in capsys.readouterr().out.splitlines()]
        assert output[0]=={'ready':True,'scanner':2002,'target':2003}
        assert output[1]=={'counters':{}}
        assert namespace['readonly_reached'] is True
        assert writes['/proc/sys/net/ipv4/ip_forward']=='1'
        assert all(value=='0' for key,value in writes.items() if key.endswith('rp_filter'))
        assert sum(argv[:3]==[tools['ip'],'link','add'] for argv in calls)==2
        assert not any('eth0' in argv or 'tap0' in argv for argv in calls)
    assert len(children)==2 and all(p.stdin.closed for p in children)


def test_control_channel_reads_only_bounded_json():
    with subprocess.Popen([sys.executable,'-I','-c','print(\'{"ready": true}\')'],stdout=subprocess.PIPE) as process:
        assert gate.read_line(process)=={'ready':True}
    with subprocess.Popen([sys.executable,'-I','-c','pass'],stdout=subprocess.PIPE) as process:
        with pytest.raises(AdapterUnavailable,match='control_eof'):
            gate.read_line(process)


def test_cleanup_closes_pinned_namespace_fds_and_verifies_parent(monkeypatch,tmp_path):
    fixture=gate.GatewayFixture()
    fixture.before={name:os.readlink('/proc/self/ns/'+name) for name in ('net','user')}
    marker=tmp_path/'fd';marker.write_text('fixture')
    fd=os.open(marker,os.O_RDONLY);fixture.fds=[fd]
    class Process:
        pid=999999
        def __init__(self):
            import io
            self.stdin=io.BytesIO();self.stdout=io.BytesIO();self.stderr=None
        def wait(self,timeout):assert self.stdin.closed
    fixture.process=Process()
    monkeypatch.setattr(gate.NmapAdapter,'_group_gone',lambda pid:True)
    checks=[];monkeypatch.setattr(gate,'verify_privileges',lambda:checks.append(True))
    fixture.close()
    assert fixture.fds==[] and checks==[True]
    with pytest.raises(OSError) as error:os.fstat(fd)
    assert error.value.errno==errno.EBADF


def test_kali_udp_gateway_acceptance():
    if os.environ.get('UPTIP_UDP_GATEWAY_TEST')!='1':
        pytest.skip('Explicit isolated raw UDP gateway acceptance opt-in required')
    values=[os.environ.get('UPTIP_TEST_NMAP_'+name) for name in ('EXECUTABLE','SHA256','VERSION')]
    if not all(values):pytest.fail('Provide the administrator-verified Nmap pin')
    result=gate.run_gateway_acceptance(AdapterConfig(*values,20,1024*1024,1))
    outcome=result['outcome']
    assert outcome.terminated and not outcome.partial and outcome.exit_code==0, (
        f'Isolated Nmap failed: exit={outcome.exit_code}, reason={outcome.reason}, '
        f'fixture-only stderr={outcome.stderr[:2048]!r}')
    import xml.etree.ElementTree as ET
    root=ET.fromstring(outcome.stdout)
    hosts=root.findall('host');assert len(hosts)==1
    assert [a.get('addr') for a in hosts[0].findall('address') if a.get('addrtype')=='ipv4']==[gate.TARGET]
    ports=hosts[0].findall('ports/port')
    assert len(ports)==1 and ports[0].get('protocol')=='udp' and ports[0].get('portid')==str(gate.PORT)
    assert ports[0].find('state').get('state')=='open','open|filtered is not positive evidence'
    assert root.find('runstats/finished').get('exit')=='success'
    assert result['execution_enabled'] is False and result['parent_unchanged'] is True
    print(json.dumps({'gateway_containment':'passed','nmap_fixture':'passed',
                      'production_udp_enabled':False,'counters':result['counters']}))
