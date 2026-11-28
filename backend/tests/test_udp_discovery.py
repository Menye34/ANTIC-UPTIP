"""UDP contracts and disposable-PostgreSQL integration; no external scanners."""
from contextlib import contextmanager
from copy import deepcopy
from datetime import timedelta
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from app import nmap_udp_profile as profile
from app import udp_start_preparation as scheduling
from app.baseline_catalog import fingerprint
from app.dispatch_verification import DispatchDenied, DispatchDeferred, verify
from app.nmap_adapter import AdapterConfig, AdapterUnavailable, ScanOutcome, NmapAdapter
from app.nmap_udp_adapter import UdpNmapAdapter
from app.udp_network_boundary import rules, SETUP, endpoint, message
from app.udp_results import parse_udp
from app.nmap_profiles import resolve
from app.execution_orchestration import ExecutionRunner
from app.execution_results import EvidenceStore
from app.models import Assessment, BaselineExecutionRequest, ServiceDiscoveryConsent, ServiceDiscoveryRevocation, SecurityObservation
from app.baseline_maintenance import record_tool_state
from app.baseline_resolution import reconcile
from test_automatic_service_start import automatic  # noqa: F401
from test_scheduling_start import prepared, get_review, confirm  # noqa: F401
from test_expanded_service_start import host_preparation  # noqa: F401
from test_execution_orchestration import BorrowedFactory, FakeAdapter


def xml(state='open', *, service=True):
    return ('<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap"><scaninfo type="udp" protocol="udp" numservices="3" services="53,123,161"/><host>'
        '<status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><ports>'
        '<port protocol="udp" portid="53"><state state="'+state+'"/>'
        + ('<service name="http" method="table" product="not trusted"/>' if service else '')
        + '</port><extraports state="closed" count="2"/></ports></host><runstats><finished exit="success"/>'
        '<hosts total="1" up="1" down="0"/></runstats></nmaprun>').encode()


def test_udp_plan_and_scheduling_have_distinct_explicit_consent(host_preparation):
    value=scheduling.prepare(host_preparation)
    assert scheduling.validate(value)
    assert value['authorized_udp_ports']==[53,123,161]
    assert value['host_preparation']==host_preparation
    assert value['scheduling_policy']['purpose']=='schedule_only'
    assert profile.validate_plan(value['plan'])
    assert profile.authority()['network_boundary']=='independent-rootless-udp-gateway-v1'
    assert value['plan']['arguments'][-2:]==['-p','53,123,161']
    assert '--script' not in value['plan']['arguments'] and '-sV' not in value['plan']['arguments']
    assert not scheduling.validate(host_preparation)
    altered=deepcopy(value);altered['authorized_udp_ports']=[53,8080]
    assert not scheduling.validate(altered)


@pytest.mark.parametrize('ports',[[],[True],[0],[65536],[53,53],[8080],['53'],[53,123,161,500]])
def test_unapproved_udp_ports_fail_closed(ports):
    with pytest.raises((ValueError,TypeError)):profile.plan('192.0.2.1',ports)


@pytest.mark.parametrize('target',['127.0.0.1','0.0.0.0','224.0.0.1','255.255.255.255','10.0.2.2','198.18.0.1','example.test','::1','192.0.2.1;id'])
def test_gateway_internal_and_nonliteral_addresses_are_not_targets(target):
    with pytest.raises((ValueError,TypeError)):profile.plan(target)
    with pytest.raises((ValueError,TypeError)):endpoint(target,[53])


@pytest.mark.parametrize('state',['open','open|filtered','closed','filtered'])
def test_exact_udp_port_states_never_create_services_or_version_claims(state):
    row,=parse_udp(xml(state),'192.0.2.1',[53,123,161])
    assert row=={'address':'192.0.2.1','port':53,'state':state,'transport':'udp'}
    assert resolve('udp-discovery',1).observations(xml(state),profile.plan('192.0.2.1'))==[row]


@pytest.mark.parametrize('content',[b'',b'<broken>',xml().replace(b'exit="success"',b'exit="error"'),
    xml().replace(b'192.0.2.1',b'192.0.2.2'),xml().replace(b'portid="53"',b'portid="8080"'),
    xml().replace(b'protocol="udp"',b'protocol="tcp"'),xml('unknown'),
    xml().replace(b'</ports>',b'<script id="anything"/></ports>'),
    b'<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]>'+xml(),
    xml().replace(b'</ports>',b'<port protocol="udp" portid="53"><state state="open"/></port></ports>')])
def test_partial_invalid_or_unbound_evidence_is_rejected(content):
    with pytest.raises(ValueError):parse_udp(content,'192.0.2.1',[53,123,161])


def test_aggregate_states_do_not_invent_individual_results():
    content=xml().split(b'<port protocol=')[0]+b'<extraports state="closed" count="3"/></ports></host><runstats><finished exit="success"/><hosts total="1" up="1" down="0"/></runstats></nmaprun>'
    assert parse_udp(content,'192.0.2.1',[53,123,161])==[]


def test_gateway_rules_default_deny_both_raw_sending_paths_and_bound_replies():
    value=rules('192.0.2.1',[53,123,161])
    assert value.count('policy drop')==4
    assert value.index('ip frag-off & 0x3fff')<value.index('udp dport !=')
    for condition in ['ether type != ip','ip hdrlength != 5','ip length > 1200',
        'ip saddr != 198.18.0.2','ip daddr != 192.0.2.1','ip protocol != udp',
        'udp dport != { 53, 123, 161 }','limit rate over 10/second','ct state established',
        'icmp type destination-unreachable ct state related','masquerade']:
        assert condition in value
    assert 'ct state established,related accept' not in value
    compile(SETUP,'<udp-setup>','exec')
    assert "'/proc/sys/net/ipv4/'" in SETUP
    assert "--net','--mount'" in SETUP and 'relay_ready' in SETUP


def config():return AdapterConfig('/trusted/nmap','a'*64,'7.99',180,1024*1024,1)


class Boundary:
    enforced=False
    def __init__(self, *, cleanup_fails=False):self.cleanup_fails=cleanup_fails;self.calls=[]
    @contextmanager
    def restrict(self,target,ports):
        self.calls.append((target,ports));self.enforced=True
        try:yield self
        finally:
            self.enforced=False
            if self.cleanup_fails:raise AdapterUnavailable('udp_gateway_cleanup_unverified')


def test_adapter_keeps_supervisor_safety_and_marks_uncertain_cleanup(monkeypatch):
    boundary=Boundary();adapter=UdpNmapAdapter(config(),boundary=boundary)
    def run(self,plan,*,safe,launched,**kw):
        assert safe();launched('synthetic-process');return ScanOutcome(xml(),b'',0,'scanner_exited',True,False)
    monkeypatch.setattr(NmapAdapter,'run',run)
    seen=[]
    result=adapter.run(profile.plan('192.0.2.1'),safe=lambda:True,launched=seen.append)
    assert not result.partial and seen==['synthetic-process']
    assert boundary.calls==[('192.0.2.1',[53,123,161])]
    adapter.boundary=Boundary(cleanup_fails=True)
    result=adapter.run(profile.plan('192.0.2.1'),safe=lambda:True,launched=lambda _:None)
    assert result.partial and not result.terminated and result.reason=='udp_gateway_cleanup_unverified'
    assert 'NMAP_UNPRIVILEGED' not in adapter.environment()


def test_udp_version_probe_uses_disconnected_capability_free_boundary(monkeypatch):
    boundary=Boundary();adapter=UdpNmapAdapter(config(),boundary=boundary);adapter.probe_boundary=Boundary()
    def run(self,plan,*,safe,launched,version_probe,**kw):
        assert plan is None and version_probe and safe()
        assert not boundary.enforced
        return ScanOutcome(b'Nmap version 7.99 test',b'',0,'scanner_exited',True,False)
    monkeypatch.setattr(NmapAdapter,'run',run)
    adapter.verify()
    assert adapter.probe_boundary.calls==[(None,None)] and boundary.calls==[]


@pytest.fixture
def udp_started(client,db,automatic):
    path,headers=automatic
    record_tool_state(db,'Nmap','enabled',['ipv4-discovery','tcp-service-discovery','udp-discovery'])
    reconcile(db,db.get(Assessment,UUID(path.rsplit('/',1)[1])),'tool_state_changed');db.commit()
    review=get_review(client,path)['start_review']
    udp=next(a for a in review['eligible_activities'] if a['profile_id']=='udp-discovery')
    assert udp['scheduling_preparation']['authorized_udp_ports']==[53,123,161]
    key=str(uuid4())
    result=confirm(client,path,headers,review,key)
    assert result.status_code==201,result.text
    assert result.json()['queued_execution_count']==3
    assert confirm(client,path,headers,review,key).json()==result.json()
    rows=db.scalars(select(BaselineExecutionRequest).where(
        BaselineExecutionRequest.assessment_id==UUID(result.json()['assessment_id']))).all()
    return path,headers,{r.profile_id:r for r in rows}


def test_udp_requires_completed_host_then_persists_only_port_evidence(client,db,udp_started,tmp_path):
    path,_,rows=udp_started;udp=rows['udp-discovery'];host=rows['network-discovery']
    with pytest.raises(DispatchDeferred):verify(db,udp)
    factory=BorrowedFactory(db);tmp_path.chmod(0o700);store=EvidenceStore(tmp_path)
    assert ExecutionRunner(factory,FakeAdapter(),store,'fake-host').run(host.id)
    assert verify(db,udp)['plan']==profile.plan('192.0.2.1')
    class Scanner(FakeAdapter):
        def run(self,plan,*,safe,launched,launch_guard):
            assert profile.validate_plan(plan)
            with launch_guard():assert safe();launched('synthetic-udp:123:456')
            return ScanOutcome(xml('open|filtered'),b'',0,'scanner_exited',True,False)
    runner=ExecutionRunner(factory,Scanner(),store,'fake-udp')
    assert runner.run(udp.id) and udp.status=='Completed'
    assert not runner.run(udp.id)
    found=db.scalars(select(SecurityObservation).where(SecurityObservation.assessment_id==udp.assessment_id,
        SecurityObservation.observation_type=='udp_port_discovery')).all()
    assert len(found)==1 and found[0].data['state']=='open|filtered'
    from app.models import ExecutionAttempt,ScannerEvidence
    from app.execution_results import process
    attempt=db.scalar(select(ExecutionAttempt).where(ExecutionAttempt.request_id==udp.id))
    source=db.scalar(select(ScannerEvidence).where(ScannerEvidence.attempt_id==attempt.id,ScannerEvidence.format=='nmap-xml'))
    first=process(db,attempt,source,source.content)
    assert process(db,attempt,source,source.content).id==first.id
    assert len(db.scalars(select(SecurityObservation).where(SecurityObservation.evidence_id==source.id)).all())==1
    listing=client.get(path+'/testing/recommendations').json()
    assert listing['count']==0
    detail=client.get(path+'/testing/executions/'+str(udp.id))
    assert detail.status_code==200,detail.text


@pytest.mark.parametrize('change',['expired','revoked','wrong_actor','tcp_source','changed_ports','scope'])
def test_udp_authorization_rejects_invalid_or_reused_receipts(db,udp_started,change,tmp_path):
    _,_,rows=udp_started;request=rows['udp-discovery']
    tmp_path.chmod(0o700)
    assert ExecutionRunner(BorrowedFactory(db),FakeAdapter(),EvidenceStore(tmp_path),'fake-host').run(rows['network-discovery'].id)
    consent=db.get(ServiceDiscoveryConsent,request.id)
    # Characterize validation without writing immutable receipt mutations.
    original_get=db.get
    saved=deepcopy(consent.snapshot)
    fields={key:getattr(consent,key) for key in ('assessment_id','target_id','actor_id','created_at','expires_at','digest')}
    fake=SimpleNamespace(snapshot=saved,**fields)
    if change=='expired':fake.expires_at=fake.created_at-timedelta(seconds=1)
    elif change=='wrong_actor':saved['actor_id']='wrong';fake.digest=fingerprint(saved)
    elif change=='tcp_source':saved['source']='assessment_start';fake.digest=fingerprint(saved)
    elif change=='changed_ports':saved['preparation']['plan']['ports']=[53,8080];fake.digest=fingerprint(saved)
    elif change=='scope':
        assessment=original_get(Assessment,request.assessment_id);assessment.scope_revision+=1
    def get(model,key,*a,**kw):
        if model is ServiceDiscoveryConsent and key==request.id:return fake
        if model is ServiceDiscoveryRevocation and key==request.id and change=='revoked':return object()
        return original_get(model,key,*a,**kw)
    from unittest.mock import patch
    with patch.object(db,'get',get),pytest.raises(DispatchDenied):verify(db,request)

@pytest.fixture
def dispatch_facts(host_preparation,monkeypatch):
    from datetime import datetime,timezone
    from uuid import uuid4
    from app import udp_discovery as udp
    now=datetime.now(timezone.utc)
    request=SimpleNamespace(id=uuid4(),assessment_id=UUID(host_preparation['assessment_id']),
        target_id=UUID(host_preparation['target_id']),authorization_id=uuid4(),
        profile_id='udp-discovery',profile_version=1,tool='Nmap',activity='UDP Discovery',status='Queued')
    host=SimpleNamespace(id=uuid4(),assessment_id=request.assessment_id,target_id=request.target_id,
        authorization_id=request.authorization_id,status='Completed')
    prep={'host_request_id':str(host.id),'plan':profile.plan('192.0.2.1'),'start_snapshot_digest':'a'*64,
        'scope_revision':1,'target_revision':1,'tool_revision':1,'evaluation_id':str(uuid4()),
        'evaluation_fingerprint':'b'*64}
    reviewed=scheduling.prepare(host_preparation)
    auth=SimpleNamespace(id=request.authorization_id,actor_id=uuid4(),snapshot={'eligible_activities':[
        {'target_id':str(request.target_id),'profile_id':'udp-discovery','tool':'Nmap',
         'activity':'UDP Discovery','version':1,'profile_digest':profile.authority()['digest'],
         'scheduling_preparation':reviewed}]})
    expiry=now+timedelta(minutes=20)
    saved={'schema_version':1,'source':'udp_assessment_start','confirmed':True,'actor_id':str(auth.actor_id),
        'expires_at':expiry.isoformat(),'preparation':prep,'reviewed_preparation':reviewed}
    consent=SimpleNamespace(assessment_id=request.assessment_id,target_id=request.target_id,
        created_at=now-timedelta(minutes=1),expires_at=expiry,actor_id=auth.actor_id,snapshot=saved,digest=fingerprint(saved))
    request.authorized_activity={'target_value':'192.0.2.1','udp_consent_digest':consent.digest,
        'scheduling_preparation':{'plan':prep['plan'],'parameter_digest':prep['plan']['parameter_digest']}}
    from app.models import AssessmentStartAuthorization
    records={(BaselineExecutionRequest,host.id):host,(ServiceDiscoveryConsent,request.id):consent,
        (AssessmentStartAuthorization,auth.id):auth}
    db=SimpleNamespace(get=lambda model,key:records.get((model,key)))
    monkeypatch.setattr(udp,'preparation',lambda db,host:deepcopy(prep))
    return db,request,host,consent,auth,records


def test_independent_udp_dispatch_contract_and_live_attempt_ownership(dispatch_facts):
    from datetime import datetime,timezone
    db,request,host,consent,auth,_=dispatch_facts
    assert verify(db,request)['execution_authorized'] is True
    candidate=SimpleNamespace(request_id=request.id,worker_id='worker',claim_id='claim',status='Running',
        lease_expires_at=datetime.now(timezone.utc)+timedelta(seconds=30),cancellation_requested_at=None,timeout_seconds=180,
        parameters=profile.plan('192.0.2.1'),parameter_digest=profile.plan('192.0.2.1')['parameter_digest'])
    assert verify(db,request,attempt=candidate,worker_id='worker',claim_id='claim')['plan']==candidate.parameters
    candidate.cancellation_requested_at=datetime.now(timezone.utc)
    with pytest.raises(DispatchDenied,match='worker_ownership_invalid'):
        verify(db,request,attempt=candidate,worker_id='worker',claim_id='claim')


@pytest.mark.parametrize('failure',['queued_host','failed_host','revoked','expired','wrong_target',
    'digest','tcp_receipt','reviewed_plan','wrong_profile','stopped_request','activity','other_actor'])
def test_udp_binding_failures_preserve_fail_closed_dispatch_without_database(dispatch_facts,failure):
    from datetime import datetime,timezone
    db,request,host,consent,auth,records=dispatch_facts
    if failure=='queued_host':host.status='Queued'
    elif failure=='failed_host':host.status='Failed'
    elif failure=='revoked':records[(ServiceDiscoveryRevocation,request.id)]=object()
    elif failure=='expired':consent.expires_at=datetime.now(timezone.utc)-timedelta(seconds=1)
    elif failure=='wrong_target':consent.target_id=host.id
    elif failure=='digest':consent.digest='0'*64
    elif failure=='tcp_receipt':consent.snapshot['source']='assessment_start';consent.digest=fingerprint(consent.snapshot)
    elif failure=='reviewed_plan':consent.snapshot['reviewed_preparation']['plan']['ports']=[8080]
    elif failure=='wrong_profile':request.profile_version=2
    elif failure=='stopped_request':request.status='Blocked'
    elif failure=='activity':auth.snapshot['eligible_activities'][0]['activity']='Service Discovery'
    elif failure=='other_actor':auth.actor_id=host.id
    with pytest.raises(DispatchDenied):verify(db,request)

@pytest.mark.parametrize('payload',[b'{}\n',b'[]\n',b'not-json\n',b'x'*2048,b''])
def test_gateway_handshake_is_bounded_and_never_accepts_arbitrary_output(payload):
    import os
    import json
    from app.udp_network_boundary import message
    read_fd,write_fd=os.pipe()
    os.write(write_fd,payload);os.close(write_fd)
    with os.fdopen(read_fd,'rb',buffering=0) as stream:
        process=SimpleNamespace(stdout=stream)
        if payload==b'{}\n':assert message(process)=={}
        else:
            with pytest.raises((AdapterUnavailable,json.JSONDecodeError)):message(process)


def test_gateway_setup_logs_only_fixed_stage_and_numeric_failure(caplog):
    import os
    from app.udp_network_boundary import message
    read_fd,write_fd=os.pipe()
    os.write(write_fd,b'{"error":"gateway_firewall","exit":2,"errno":1,"stderr":"SECRET"}\n');os.close(write_fd)
    with os.fdopen(read_fd,'rb',buffering=0) as stream,pytest.raises(AdapterUnavailable,match='setup_failed'):
        message(SimpleNamespace(stdout=stream))
    assert 'gateway_firewall' in caplog.text and 'exit=2 errno=1' in caplog.text
    assert 'SECRET' not in caplog.text


def test_live_boundary_cannot_be_reentered_or_used_without_enforcement(monkeypatch):
    from app.udp_network_boundary import UdpNetworkBoundary
    boundary=UdpNetworkBoundary()
    assert not boundary.enforced
    with pytest.raises(AdapterUnavailable):boundary.launch_context(profile.plan('192.0.2.1'))
    boundary.poisoned=True
    with pytest.raises(AdapterUnavailable,match='not_reusable'):
        with boundary.restrict('192.0.2.1',[53]):pytest.fail('must not enter')


def test_result_registration_never_grants_udp_to_the_uncontained_tcp_adapter():
    adapter=NmapAdapter(config())
    assert resolve('udp-discovery',1).validate_plan(profile.plan('192.0.2.1'))
    assert not adapter.validate_execution_plan(profile.plan('192.0.2.1'))
    with pytest.raises(AdapterUnavailable,match='unsupported_invocation'):
        adapter.run(profile.plan('192.0.2.1'),safe=lambda:True,launched=lambda _:pytest.fail('must not launch'))
