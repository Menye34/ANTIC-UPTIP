"""ZAP passive contracts and bounded mocked workflow; no external scanning."""
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
from uuid import uuid4
import json
import pytest

from app import zap_profile as profile
from app.zap_normalizer import normalize
from app.zap_network_boundary import ZapNetworkBoundary
from app.zap_adapter import ZapAdapter,ZapConfig
from app.zap_runtime import PROGRAM
from app.nmap_adapter import AdapterUnavailable
from app.recommendation_planner import plan_recommendations
from app.baseline_catalog import fingerprint


def plan():return profile.plan('192.0.2.1',80,'http')


def report():
    return {'@version':'2.17.0','site':[{'@host':'192.0.2.1','@port':'80','@ssl':'false',
        'alerts':[{'pluginid':'10038','alert':'CSP Header Not Set','riskcode':'2','confidence':'2',
        'desc':'<p>Scanner description</p>','solution':'Review headers',
        'instances':[{'uri':'http://192.0.2.1/','method':'GET','evidence':'<script>text</script>'}]}]}]}


def encoded(value=None):return json.dumps(report() if value is None else value).encode()


def receipt(content,candidate=None):
    candidate=plan() if candidate is None else candidate
    return json.dumps({'schema_version':1,'profile_id':'zap-http-passive','parameter_digest':candidate['parameter_digest'],
        'request_url':candidate['endpoint_preview'],'method':'GET','response_status':200,'redirects_followed':False,
        'passive_queue_drained':True,'report_sha256':sha256(content).hexdigest()}).encode()


def observed(**updates):
    return SimpleNamespace(id=uuid4(),target_id=uuid4(),evidence_id=uuid4(),is_partial=False,
        observation_type='service_discovery',data={'address':'192.0.2.1','port':80,'state':'open',
        'transport':'tcp','service':'http',**updates})


def test_verified_http_has_two_distinct_objectives_without_asserting_application_identity():
    source=observed();values=plan_recommendations([source])
    assert {i['suggested_tool'] for i in values}=={'Nikto','OWASP ZAP'}
    zap=next(i for i in values if i['suggested_tool']=='OWASP ZAP')
    assert zap['proposed_test']['id']=='http-response-passive-assessment'
    assert zap['source_observation_id']==source.id and zap['source_evidence_id']==source.evidence_id
    assert 'does not assert a verified web application' in zap['reason']
    assert zap['execution_available'] is False and zap['tool_integration_status']=='pending_integration'
    from app.recommendation_capabilities import CAPABILITIES
    nikto=next(i for i in values if i['suggested_tool']=='Nikto')
    capability=next(c for c in CAPABILITIES if c.key=='http-server-assessment')
    from app.recommendation_planner import normalized_fact
    assert nikto['id']==fingerprint({'planner_version':2,'target_id':str(source.target_id),
        'fact':normalized_fact(source),'capability':capability.snapshot()})


@pytest.mark.parametrize('kind,changes',[
    ('host_discovery',{}),('udp_port_discovery',{'transport':'udp','state':'open|filtered'}),
    ('udp_port_discovery',{'transport':'udp','state':'open'}),('service_discovery',{'service':'ssh'}),
    ('service_discovery',{'service':'domain','port':53}),('service_discovery',{'state':'filtered'}),
    ('service_discovery',{'transport':'udp'})])
def test_unsupported_evidence_does_not_invent_zap_recommendations(kind,changes):
    source=observed(**changes);source.observation_type=kind
    assert not any(i['suggested_tool']=='OWASP ZAP' for i in plan_recommendations([source]))


def test_pending_zap_profile_cannot_dispatch_or_reuse_nikto_plan():
    value=plan();assert profile.validate_plan(value)
    assert not profile.integration_available() and not profile.dispatch_enabled(value)
    for name in ['arguments','url','script','proxy']:
        assert not profile.validate_plan({**value,name:'anything'})
    assert profile.authority()['execution_enabled'] is False
    from app.nikto_profile import plan as nikto_plan
    assert not profile.validate_plan(nikto_plan('192.0.2.1',80,'http'))


@pytest.mark.parametrize('target,port,scheme',[('127.0.0.1',80,'http'),('10.0.2.2',80,'http'),
    ('example.test',80,'http'),('::1',80,'http'),('192.0.2.1',53,'http'),('192.0.2.1',True,'http'),
    ('192.0.2.1',80,'file'),('192.0.2.1;id',80,'http')])
def test_endpoint_is_literal_and_does_not_expand_scope(target,port,scheme):
    with pytest.raises((ValueError,TypeError)):profile.plan(target,port,scheme)


def test_raw_report_and_request_receipt_normalize_as_unverified_alerts():
    raw=encoded();rows=normalize(raw,plan(),receipt(raw))
    assert rows[0]['type']=='zap_http_response' and rows[0]['data']['response_status']==200
    alert=rows[1];assert alert['type']=='zap_passive_alert'
    assert alert['data']['reported_risk']=='Medium' and 'severity' not in alert['data']
    assert alert['data']['evidence']=='<script>text</script>'
    assert alert['data']['interpretation']=='passive_scanner_alert_requires_analyst_validation'
    assert normalize(raw,plan(),receipt(raw))==rows
    duplicated=report();duplicated['site'][0]['alerts']*=2;raw=encoded(duplicated)
    assert len(normalize(raw,plan(),receipt(raw)))==2


def test_empty_alert_report_requires_receipt_backed_response_coverage():
    raw=encoded({'@version':'2.17.0','site':[]})
    rows=normalize(raw,plan(),receipt(raw))
    assert len(rows)==1 and rows[0]['type']=='zap_http_response'
    for missing in [b'',b'{}',b'null']:
        with pytest.raises(ValueError):normalize(raw,plan(),missing)


@pytest.mark.parametrize('change',['version','host','port','ssl','risk','confidence','method','url','attack','plugin'])
def test_malformed_unbound_and_active_results_fail_closed(change):
    value=report();site=value['site'][0];alert=site['alerts'][0];instance=alert['instances'][0]
    if change=='version':value['@version']='other'
    elif change in ('host','port','ssl'):site['@'+change]={'host':'192.0.2.2','port':'443','ssl':'true'}[change]
    elif change in ('risk','confidence'):alert['riskcode' if change=='risk' else change]='9'
    elif change=='method':instance['method']='POST'
    elif change=='url':instance['uri']='http://192.0.2.1/admin'
    elif change=='attack':instance['attack']='active payload'
    else:alert['pluginid']='not-a-rule'
    raw=encoded(value)
    with pytest.raises(ValueError):normalize(raw,plan(),receipt(raw))


@pytest.mark.parametrize('change',['digest','redirect','pending','target','status'])
def test_receipt_must_prove_the_exact_complete_request(change):
    raw=encoded();value=json.loads(receipt(raw))
    field={'digest':'report_sha256','redirect':'redirects_followed','pending':'passive_queue_drained',
           'target':'request_url','status':'response_status'}[change]
    value[field]={'digest':'0'*64,'redirect':True,'pending':False,'target':'http://192.0.2.2/','status':True}[change]
    with pytest.raises(ValueError):normalize(raw,plan(),json.dumps(value).encode())


def test_boundary_extends_workspace_without_changing_default_nikto_guards():
    boundary=ZapNetworkBoundary();boundary.workspace='/tmp/uptip-zap-test'
    script=boundary.holder_program();compile(script,'<zap-holder>','exec')
    assert "b'tmpfs'" in script and 'size=256m,mode=0700' in script
    assert script.index('mount_readonly')<script.index('zap_workspace')
    assert '0x8914' in script  # Bring up private loopback for the child-only API.
    rules=boundary.firewall_rules('192.0.2.1',80)
    assert 'ip daddr 192.0.2.1 tcp dport 80 accept' in rules
    assert 'ip daddr 127.0.0.1 tcp dport 8097 accept' in rules
    assert rules.count('policy drop')==3
    from app.nikto_network_boundary import NamespaceBoundary,HOLDER
    assert NamespaceBoundary().holder_program()==HOLDER
    assert '8097' not in NamespaceBoundary().firewall_rules('192.0.2.1',80)


def test_runtime_uses_only_fixed_api_actions_and_disables_redirects(monkeypatch,tmp_path):
    import http.client,subprocess,sys,io
    from urllib.parse import parse_qs
    calls=[];processes=[]
    class Process:
        returncode=None
        def poll(self):return self.returncode
        def wait(self,timeout):self.returncode=0;return 0
        def terminate(self):self.returncode=0
        def kill(self):self.returncode=-9
    def spawn(argv,**kwargs):
        assert '-silent' in argv and '-daemon' in argv and '-Xmx512m' in argv
        assert kwargs.get('start_new_session') is not True
        p=Process();processes.append(p);return p
    raw=encoded()
    class Connection:
        def __init__(self,host,port,timeout):assert (host,port)==('127.0.0.1',8097)
        def request(self,method,path,body,headers):
            assert method=='POST';calls.append((path,parse_qs(body.decode())))
        def getresponse(self):
            path,values=calls[-1]
            if '/version/' in path:result={'version':'2.17.0'}
            elif '/sendRequest/' in path:
                assert values['followRedirects']==['false']
                assert values['request'][0].startswith('GET http://192.0.2.1:80/ HTTP/1.1')
                result={'sendRequest':[{'responseHeader':'HTTP/1.1 200 OK\r\n'}]}
            elif '/recordsToScan/' in path:result={'recordsToScan':'0'}
            elif '/generate/' in path:
                (tmp_path/'result.json').write_bytes(raw);result={'generate':'OK'}
            else:
                assert '/shutdown/' in path;result={'shutdown':'OK'}
            return SimpleNamespace(status=200,read=lambda limit:json.dumps(result).encode())
        def close(self):pass
    stdout=io.TextIOWrapper(io.BytesIO(),encoding='utf-8');stderr=io.StringIO()
    monkeypatch.setattr(http.client,'HTTPConnection',Connection)
    monkeypatch.setattr(subprocess,'Popen',spawn)
    with monkeypatch.context() as m:
        m.setattr(sys,'stdout',stdout);m.setattr(sys,'stderr',stderr)
        exec(compile(PROGRAM,'<zap-runtime>','exec'),{'CONFIG':{
            'java':'/trusted/java','jar':'/trusted/zap.jar','install':'/trusted/zap',
            'workspace':str(tmp_path),'version_probe':False,'plan':plan(),'environment':{}}})
    stdout.flush()
    assert stdout.buffer.getvalue()==raw
    assert len(normalize(raw,plan(),stderr.getvalue().encode()))==2
    assert {path for path,_ in calls}=={'/JSON/core/view/version/','/JSON/core/action/sendRequest/',
        '/JSON/pscan/view/recordsToScan/','/JSON/reports/action/generate/','/JSON/core/action/shutdown/'}
    assert all(p.returncode==0 for p in processes)


def test_adapter_refuses_missing_containment_before_launch():
    config=ZapConfig('/trusted/python','a'*64,'/trusted/java','b'*64,'c'*64)
    adapter=ZapAdapter(config)
    with pytest.raises(AdapterUnavailable,match='network_boundary_required'):adapter.verify()

# Real SQL/API integration below uses only conftest's explicitly marked local
# disposable database. Scanner output is synthetic, never a real network scan.
from test_automatic_service_start import automatic  # noqa: E402,F401
from test_scheduling_start import prepared,get_review,confirm  # noqa: E402,F401


@pytest.fixture
def zap_recommendation(client,db,automatic,tmp_path):
    from uuid import UUID
    from sqlalchemy import select
    from app.models import BaselineExecutionRequest
    from app.execution_orchestration import ExecutionRunner
    from app.execution_results import EvidenceStore
    from test_execution_orchestration import BorrowedFactory,FakeAdapter
    from test_service_discovery import ServiceAdapter,xml
    from dataclasses import replace
    path,headers=automatic
    response=confirm(client,path,headers,get_review(client,path)['start_review'])
    assert response.status_code==201,response.text
    requests=db.scalars(select(BaselineExecutionRequest).where(
        BaselineExecutionRequest.assessment_id==UUID(response.json()['assessment_id']))).all()
    rows={r.profile_id:r for r in requests};tmp_path.chmod(0o700)
    store=EvidenceStore(tmp_path);factory=BorrowedFactory(db)
    assert ExecutionRunner(factory,FakeAdapter(),store,'fake-host').run(rows['network-discovery'].id)
    class HttpService(ServiceAdapter):
        def run(self,candidate,**kwargs):
            return replace(super().run(candidate,**kwargs),stdout=xml([(80,'open','http','probed',None)]))
    assert ExecutionRunner(factory,HttpService(),store,'fake-service').run(rows['service-discovery'].id)
    listing=client.get(path+'/testing/recommendations').json()
    assert listing['count']==2 and listing['decision_counts']['pending_review']==2
    item=next(i for i in listing['recommendations'] if i['suggested_tool']=='OWASP ZAP')
    assert item['source_test']['execution_id']==str(rows['service-discovery'].id)
    return path,headers,item


def test_zap_pending_integration_preserves_read_only_review_csrf_and_dispatch_gate(client,db,zap_recommendation):
    from sqlalchemy import select,func
    from app.recommended_test_queue import RecommendedTestJob
    path,headers,item=zap_recommendation;endpoint=path+'/testing/recommendations/'+item['id']
    for suffix in ('/eligibility','/authorization-review','/start-readiness'):
        assert client.get(endpoint+suffix).status_code==200
    assert db.scalar(select(func.count()).select_from(RecommendedTestJob))==0
    body={'recommendation_id':item['id'],'decision':'Reviewed','review_outcome':'Accepted'}
    assert client.post(path+'/testing/completion/decisions',json=body).status_code==403
    assert client.post(path+'/testing/completion/decisions',headers=headers,json=body).status_code==200
    from app.baseline_maintenance import record_tool_state
    record_tool_state(db,'OWASP ZAP','enabled',[profile.CAPABILITY]);db.commit()
    state=client.get(endpoint+'/start-readiness').json()
    assert state['ready'] is False and state['reason_code']=='execution_integration_pending'
    assert state['endpoint']=='http://192.0.2.1:80/'
    assert client.post(endpoint+'/start',headers=headers,json={'snapshot_digest':state['snapshot_digest']}).status_code==503
    assert db.scalar(select(func.count()).select_from(RecommendedTestJob))==0
    assert profile.authority()['execution_enabled'] is False


@pytest.mark.parametrize('release',['simulated_v1','operator_v2'])
def test_zap_persistence_normalization_and_readback_under_simulated_enabled_dispatch(client,db,zap_recommendation,monkeypatch,tmp_path,release):
    from contextlib import contextmanager
    from uuid import UUID
    from sqlalchemy import select
    from app.baseline_maintenance import record_tool_state
    from app.recommended_test_queue import RecommendedTestJob
    from app.recommended_test_runner import RecommendedTestRunner
    from app.recommended_normalization import process_job
    from app.recommended_normalization_models import RecommendedObservation
    from app.nmap_adapter import ScanOutcome
    from test_execution_orchestration import BorrowedFactory
    path,headers,item=zap_recommendation;endpoint=path+'/testing/recommendations/'+item['id']
    # Only the disabled release gate is simulated for this persistence test.
    # Separate tests above enforce the actual immutable production gate.
    if release=='simulated_v1':
        monkeypatch.setattr(profile,'integration_available',lambda:True)
        monkeypatch.setattr(profile,'dispatch_enabled',profile.validate_plan)
    else:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv('UPTIP_ZAP_POLICY_VERSION','2')
        monkeypatch.setenv('UPTIP_ZAP_POLICY_DIGEST',profile.authority(2)['digest'])
    candidate=profile.plan(item['target'],item['port'],item['service'],version=2 if release=='operator_v2' else 1)
    record_tool_state(db,'OWASP ZAP','enabled',[profile.CAPABILITY]);db.commit()
    assert client.post(path+'/testing/completion/decisions',headers=headers,json={
        'recommendation_id':item['id'],'decision':'Reviewed','review_outcome':'Accepted'}).status_code==200
    state=client.get(endpoint+'/start-readiness').json();assert state['ready']
    assert client.post(endpoint+'/start',json={'snapshot_digest':state['snapshot_digest']}).status_code==403
    response=client.post(endpoint+'/start',headers=headers,json={'snapshot_digest':state['snapshot_digest']})
    assert response.status_code==202,response.text
    job=db.get(RecommendedTestJob,UUID(response.json()['id']))
    assert job.execution_plan==candidate
    class Boundary:
        enforced=False
        @contextmanager
        def restrict(self,target,port):
            assert (target,port)==('192.0.2.1',80)
            self.enforced=True
            try:yield self
            finally:self.enforced=False
    class Scanner:
        calls=0
        def run(self,candidate,*,safe,launched,launch_guard):
            assert candidate==job.execution_plan
            with launch_guard():assert safe();launched('synthetic-zap-process')
            self.calls+=1;raw=encoded()
            return ScanOutcome(raw,receipt(raw,candidate),0,'scanner_exited',True,False)
    scanner=Scanner();runner=RecommendedTestRunner(BorrowedFactory(db),scanner,boundary=Boundary())
    assert runner.run(job.id) and job.status=='Completed'
    assert not runner.run(job.id) and scanner.calls==1
    normalized=process_job(db,job.id);assert normalized.status=='Succeeded'
    assert process_job(db,job.id).id==normalized.id
    observations=db.scalars(select(RecommendedObservation).where(RecommendedObservation.job_id==job.id)).all()
    assert {o.observation_type for o in observations}=={'zap_http_response','zap_passive_alert'}
    detail=client.get(path+'/testing/executions/'+str(job.id))
    assert detail.status_code==200,detail.text
    assert detail.json()['test_name']=='HTTP Response Passive Assessment'
    assert detail.json()['tool']=='OWASP ZAP'
    assert client.get(endpoint+'/start-receipt').json()['id']==str(job.id)

@pytest.mark.parametrize('raw',[b'',b'null',b'[]',b'{broken',b'\xff',
    b'{"@version":"2.17.0","@version":"2.17.0","site":[]}'])
def test_missing_malformed_and_duplicate_report_keys_are_not_success(raw):
    with pytest.raises(ValueError):normalize(raw,plan(),receipt(raw))


@pytest.mark.parametrize('messages,flags',[
    (b'Could not reserve enough space',['jvm_memory_limit']),
    (b'Operation not permitted',['runtime_permission_denied']),
    (b'Operation not permitted\nNative memory allocation',
     ['jvm_memory_limit','runtime_permission_denied']),
])
def test_java_failure_diagnostics_never_expose_private_helper_output(monkeypatch,tmp_path,messages,flags):
    import subprocess,sys,io,os
    class Process:
        returncode=1
        def poll(self):return 1
    def spawn(argv,**kwargs):
        assert kwargs['stdout']==kwargs['stderr']
        # Exercise errors beyond the old 4 KiB window as well as both streams.
        os.write(kwargs['stdout'],b'api.key=PRIVATE '+b'x'*5000+messages)
        return Process()
    monkeypatch.setattr(subprocess,'Popen',spawn)
    stderr=io.StringIO()
    with monkeypatch.context() as m:
        m.setattr(sys,'stderr',stderr)
        with pytest.raises(SystemExit) as exited:
            exec(compile(PROGRAM,'<zap-runtime>','exec'),{'CONFIG':{
                'java':'/trusted/java','jar':'/trusted/zap.jar','install':'/trusted/zap',
                'workspace':str(tmp_path),'version_probe':True,'plan':None,'environment':{}}})
    assert exited.value.code==1
    value=json.loads(stderr.getvalue())
    assert value['stage']=='api_ready' and value['reason']=='java_exited'
    assert value['java_exit']==1 and value['failure_flags']==flags
    assert value['ready_attempts']==0 and value['elapsed_ms']>=0
    assert 'PRIVATE' not in stderr.getvalue()


def test_zap_creator_only_scope_isolation_and_deferred_blocker(client,db,zap_recommendation):
    from app.recommended_test_authorization import preparation,StartUnavailable
    from test_assessments import add_analyst
    from uuid import UUID
    path,headers,item=zap_recommendation
    other=add_analyst(db,'zap-other-analyst')
    with pytest.raises(StartUnavailable,match='creator_required'):
        preparation(db,UUID(path.rsplit('/',1)[1]),other.id,item['id'])
    assert client.get('/api/v1/assessments/'+str(uuid4())+'/testing/recommendations/'+item['id']+'/start-readiness').status_code==404
    assert client.post(path+'/testing/completion/decisions',headers=headers,json={
        'recommendation_id':item['id'],'decision':'Deferred'}).status_code==200
    completion=client.get(path+'/testing/completion').json()
    assert completion['summary']['decision_counts']['deferred']==1 and completion['ready'] is False
    assert client.get(path+'/testing/recommendations/'+item['id']+'/start-readiness').json()['ready'] is False


def test_zap_v2_activation_preserves_identity_review_and_requires_fresh_dispatch(client,db,zap_recommendation,monkeypatch,tmp_path):
    from uuid import UUID
    from sqlalchemy import select,func
    from app.baseline_maintenance import record_tool_state
    from app.recommended_test_queue import RecommendedTestJob
    from app.recommended_test_authorization import revalidate
    from app.recommended_test_runner import RecommendedTestRunner
    from test_execution_orchestration import BorrowedFactory
    path,headers,item=zap_recommendation;endpoint=path+'/testing/recommendations/'+item['id']
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv('UPTIP_ZAP_POLICY_VERSION',raising=False)
    monkeypatch.delenv('UPTIP_ZAP_POLICY_DIGEST',raising=False)
    record_tool_state(db,'OWASP ZAP','enabled',[profile.CAPABILITY]);db.commit()
    assert client.post(path+'/testing/completion/decisions',headers=headers,json={
        'recommendation_id':item['id'],'decision':'Reviewed','review_outcome':'Accepted'}).status_code==200
    old=client.get(endpoint+'/start-readiness').json()
    assert old['ready'] is False and old['snapshot_digest']
    monkeypatch.setenv('UPTIP_ZAP_POLICY_VERSION','2')
    monkeypatch.setenv('UPTIP_ZAP_POLICY_DIGEST',profile.authority(2)['digest'])
    listing=client.get(path+'/testing/recommendations').json()
    latest=next(row for row in listing['recommendations'] if row['id']==item['id'])
    assert latest['proposed_test']==item['proposed_test']
    assert latest['review_outcome']=='Accepted' and latest['tool_integration_status']=='integrated'
    assert latest['execution_available'] is False
    for suffix in ('/eligibility','/authorization-review','/start-readiness'):
        assert client.get(endpoint+suffix).status_code==200
    count=lambda:db.scalar(select(func.count()).select_from(RecommendedTestJob).where(
        RecommendedTestJob.assessment_id==UUID(path.rsplit('/',1)[1])))
    assert count()==0
    assert client.post(endpoint+'/start',headers=headers,json={'snapshot_digest':old['snapshot_digest']}).status_code==409
    state=client.get(endpoint+'/start-readiness').json();assert state['ready']
    result=client.post(endpoint+'/start',headers=headers,json={'snapshot_digest':state['snapshot_digest']})
    assert result.status_code==202,result.text
    replay=client.post(endpoint+'/start',headers=headers,json={'snapshot_digest':state['snapshot_digest']})
    assert replay.status_code==202 and replay.json()['already_requested'] is True and count()==1
    job=db.get(RecommendedTestJob,UUID(result.json()['id']))
    assert job.profile_version==2 and revalidate(db,job)
    saved=deepcopy(job.execution_plan)
    monkeypatch.delenv('UPTIP_ZAP_POLICY_VERSION')
    monkeypatch.delenv('UPTIP_ZAP_POLICY_DIGEST')
    assert not revalidate(db,job)
    class ForbiddenBoundary:
        def restrict(self,*args):raise AssertionError('revoked policy must never launch')
    runner=RecommendedTestRunner(BorrowedFactory(db),object(),boundary=ForbiddenBoundary())
    assert not runner.run(job.id) and job.status=='Blocked'
    monkeypatch.setenv('UPTIP_ZAP_POLICY_VERSION','2')
    monkeypatch.setenv('UPTIP_ZAP_POLICY_DIGEST',profile.authority(2)['digest'])
    assert not runner.run(job.id) and job.execution_plan==saved and job.status=='Blocked'
