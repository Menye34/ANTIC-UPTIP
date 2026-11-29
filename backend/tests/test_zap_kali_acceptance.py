"""Explicit local Kali gates; no operational DB, deployment or external scans."""
import json
import os
from pathlib import Path
import subprocess
from hashlib import file_digest
import pytest
from app.nmap_adapter import verify_privileges
from app.nikto_network_boundary import TOOLS,ENV,trusted_tool
from app.zap_adapter import ZapAdapter,ZapConfig,installation_digest,ZapRuntimeUnavailable
from app.zap_network_boundary import ZapNetworkBoundary
from app import zap_profile


def opt_in():
    if os.environ.get('UPTIP_ZAP_CONTAINMENT_TEST')!='1':
        pytest.skip('Explicit rootless Kali ZAP containment acceptance required')
    verify_privileges()


def config():
    python=trusted_tool(TOOLS['python']);java=trusted_tool('/usr/bin/java')
    with open(python,'rb') as stream:python_hash=file_digest(stream,'sha256').hexdigest()
    with open(java,'rb') as stream:java_hash=file_digest(stream,'sha256').hexdigest()
    return ZapConfig(python,python_hash,java,java_hash,installation_digest())


PROBE=r'''
import ctypes,errno,json,os,socket
status=dict(line.split(':',1) for line in open('/proc/self/status') if ':' in line)
assert all(int(status[k].strip(),16)==0 for k in ('CapEff','CapPrm','CapInh','CapAmb','CapBnd'))
assert status['NoNewPrivs'].strip()=='1' and os.statvfs('/').f_flag & os.ST_RDONLY
assert not os.statvfs(WORKSPACE).f_flag & os.ST_RDONLY
with open(WORKSPACE+'/private-marker','w') as f:f.write('private RAM only')
a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
a.sendall(b'private');assert b.recv(7)==b'private';a.close();b.close()
for kind in (socket.SOCK_DGRAM,socket.SOCK_SEQPACKET):
 try:a,b=socket.socketpair(socket.AF_UNIX,kind)
 except PermissionError:pass
 else:a.close();b.close();raise AssertionError('forbidden socketpair')
libc=ctypes.CDLL(None,use_errno=True)
assert libc.setns(-1,0x40000000)==-1 and ctypes.get_errno()==errno.EPERM
for call in (lambda:os.setsid(),lambda:os.setpgid(0,0)):
 try:call()
 except PermissionError:pass
 else:raise AssertionError('process group escape')
for family,kind,protocol in [(socket.AF_INET6,socket.SOCK_STREAM,0),
  (socket.AF_UNIX,socket.SOCK_STREAM,0),(socket.AF_INET,socket.SOCK_DGRAM,17),
  (socket.AF_INET,socket.SOCK_RAW,1),(socket.AF_PACKET,socket.SOCK_RAW,0)]:
 try:s=socket.socket(family,kind,protocol)
 except PermissionError:pass
 else:s.close();raise AssertionError('forbidden socket')
print(json.dumps({'capability_free':True,'escape_denied':True,'readonly_root':True,'private_workspace':True,'forbidden_sockets_denied':True}))
'''


def test_kali_zap_private_workspace_and_escape_guards():
    opt_in();before={k:os.readlink('/proc/self/ns/'+k) for k in ('user','net','mnt')}
    boundary=ZapNetworkBoundary()
    with boundary.restrict(None,None):
        workspace=Path(boundary.workspace)
        fds,child=boundary.launch_context(None)
        result=subprocess.run([trusted_tool(TOOLS['python']),'-I','-c','WORKSPACE='+repr(str(workspace))+'\n'+PROBE],
            pass_fds=fds,preexec_fn=child,env=ENV,cwd='/',capture_output=True,timeout=10,check=True)
        assert all(json.loads(result.stdout).values())
        assert list(workspace.iterdir())==[]  # Nothing written into the host directory.
    assert not workspace.exists() and not boundary.enforced
    verify_privileges();assert all(os.readlink('/proc/self/ns/'+k)==v for k,v in before.items())


def test_kali_zap_disconnected_startup_version_and_shutdown():
    opt_in();adapter=ZapAdapter(config(),boundary=ZapNetworkBoundary())
    adapter.verify()
    assert not adapter.boundary.enforced and adapter.boundary.workspace is None
    assert zap_profile.authority()['execution_enabled'] is False
    print(json.dumps({'zap_disconnected_runtime':'passed','version':'2.17.0','production_activation_changed':False}))


def test_kali_zap_repeated_disconnected_startup():
    opt_in()
    if os.environ.get('UPTIP_ZAP_REPEAT_STARTUP_TEST')!='1':
        pytest.skip('Additional opt-in for three sequential disconnected ZAP startups required')
    for attempt in range(1,4):
        boundary=ZapNetworkBoundary();adapter=ZapAdapter(config(),boundary=boundary)
        try:
            adapter.verify()
        except ZapRuntimeUnavailable as error:
            pytest.fail(json.dumps({'attempt':attempt,'diagnostic':error.diagnostic,
                'boundary_active':boundary.enforced,'workspace_released':boundary.workspace is None}),pytrace=False)
        assert not boundary.enforced and boundary.workspace is None
        print(json.dumps({'disconnected_startup_attempt':attempt,'result':'passed'}),flush=True)
    assert zap_profile.authority()['execution_enabled'] is False


@pytest.mark.parametrize('redirect',[False,True])
def test_kali_zap_passive_local_http_no_crawling_or_redirects(redirect):
    opt_in()
    if os.environ.get('UPTIP_ZAP_LOCAL_HTTP_TEST')!='1':
        pytest.skip('Additional opt-in for one GET to a locally bound Kali HTTP fixture required')
    from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
    import threading
    from app.zap_normalizer import normalize
    target=os.environ['UPTIP_AUTHORIZED_TEST_IPV4'];paths=[]
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            paths.append(self.path)
            if redirect:
                self.send_response(302);self.send_header('Location','/must-not-follow')
            else:
                self.send_response(200);self.send_header('Content-Type','text/html')
            self.end_headers()
            self.wfile.write(b'<html><body><a href="/must-not-crawl">Local fixture</a></body></html>')
        def log_message(self,*a):pass
    # Nonlocal IPs cannot bind: an external target cannot be substituted.
    server=ThreadingHTTPServer((target,0),Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        boundary=ZapNetworkBoundary();adapter=ZapAdapter(config(),boundary=boundary)
        adapter.verify()
        candidate=zap_profile.plan(target,server.server_port,'http')
        with boundary.restrict(target,server.server_port):
            result=adapter.run(candidate,safe=lambda:boundary.enforced and thread.is_alive(),launched=lambda _:None)
        assert result.exit_code==0 and result.terminated and not result.partial,result.stderr[:512]
        records=normalize(result.stdout,candidate,result.stderr)
        assert records[0]['data']['response_status']==(302 if redirect else 200)
        assert paths==['/']
        assert not boundary.enforced and not zap_profile.dispatch_enabled(candidate)
    finally:
        server.shutdown();server.server_close();thread.join(timeout=2)
