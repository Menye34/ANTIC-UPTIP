"""Readiness timing/error causality without Java, targets or real waits."""
import io
import json
import os
from types import SimpleNamespace

import pytest

from app.zap_runtime import PROGRAM
from app.zap_adapter import ZapRuntimeUnavailable


@pytest.mark.parametrize('mode,delay,expected',[
    ('ready',30,None), ('ready',59,None), ('ready',65,'startup_timeout'),
    ('refused',0,'startup_timeout'), ('timeout',0,'startup_timeout'),
    ('exited',0,'java_exited'), ('wrong_version',0,'version_mismatch'),
    ('unauthorized',0,'api_response_invalid'), ('malformed',0,'api_response_invalid'),
])
def test_readiness_has_wall_clock_budget_and_reports_causal_failure(monkeypatch,tmp_path,mode,delay,expected):
    import http.client
    import subprocess
    import sys
    import time
    clock=[0.0];actions=[];connections=[];processes=[]
    class Process:
        returncode=1 if mode=='exited' else None
        def poll(self):return self.returncode
        def terminate(self):self.returncode=-15
        def kill(self):self.returncode=-9
        def wait(self,timeout):self.returncode=0;return 0
    def spawn(argv,**kwargs):
        # A warning is evidence in the log, not proof of the terminal cause.
        os.write(kwargs['stderr'],b'api.key=PRIVATE Operation not permitted')
        p=Process();processes.append(p);return p
    class Connection:
        def __init__(self,host,port,timeout):
            assert (host,port)==('127.0.0.1',8097)
            assert 0<timeout<=10
            self.timeout=timeout;connections.append(self)
        def request(self,method,path,body,headers):
            assert method=='POST'
            actions.append(path)
            if mode=='timeout':
                clock[0]+=self.timeout
                raise TimeoutError('PRIVATE timeout text')
            if mode=='refused' or clock[0]<delay:
                raise ConnectionRefusedError('PRIVATE refusal text')
        def getresponse(self):
            content={'version':'other' if mode=='wrong_version' else '2.17.0'}
            raw=b'PRIVATE invalid JSON' if mode=='malformed' else json.dumps(content).encode()
            return SimpleNamespace(status=403 if mode=='unauthorized' else 200,read=lambda n:raw)
        def close(self):pass
    stderr=io.StringIO();stdout=io.StringIO()
    with monkeypatch.context() as m:
        m.setattr(time,'monotonic',lambda:clock[0])
        m.setattr(time,'sleep',lambda value:clock.__setitem__(0,clock[0]+value))
        m.setattr(subprocess,'Popen',spawn)
        m.setattr(http.client,'HTTPConnection',Connection)
        m.setattr(sys,'stderr',stderr);m.setattr(sys,'stdout',stdout)
        config={'java':'/trusted/java','jar':'/trusted/zap.jar','install':'/trusted/zap',
                'workspace':str(tmp_path),'version_probe':True,'plan':None,'environment':{}}
        if expected:
            with pytest.raises(SystemExit) as error:
                exec(compile(PROGRAM,'<readiness-test>','exec'),{'CONFIG':config})
            assert error.value.code==1
        else:
            exec(compile(PROGRAM,'<readiness-test>','exec'),{'CONFIG':config})
    assert all(p.poll() is not None for p in processes)
    assert all('/version/' in path or '/shutdown/' in path for path in actions)
    if expected:
        value=json.loads(stderr.getvalue())
        assert value['reason']==expected
        assert value['failure_flags']==['runtime_permission_denied']
        assert value['elapsed_ms']<=60000
        if expected=='startup_timeout':
            assert value['elapsed_ms']==60000
            assert value['java_exit'] is None
            assert value['api_error'] in ('connection_refused','timeout')
        if mode=='unauthorized':assert value['api_status']==403
        sanitized=ZapRuntimeUnavailable(SimpleNamespace(stderr=stderr.getvalue().encode())).diagnostic
        assert sanitized['reason']==expected
        assert sanitized['ready_attempts']==value['ready_attempts']
        assert 'PRIVATE' not in stderr.getvalue()
    else:
        assert stdout.getvalue()=='UPTIP ZAP version 2.17.0\n'
        assert stderr.getvalue()==''
        assert clock[0]==delay


def test_diagnostic_rejects_untrusted_timing_and_api_fields():
    value=dict(stage='api_ready',reason='startup_timeout',java_exit=None,
               elapsed_ms=True,ready_attempts=-1,api_error='SECRET',api_status='SECRET')
    result=ZapRuntimeUnavailable(SimpleNamespace(stderr=json.dumps(value).encode())).diagnostic
    assert result==dict(stage='api_ready',reason='startup_timeout',java_exit=None)
