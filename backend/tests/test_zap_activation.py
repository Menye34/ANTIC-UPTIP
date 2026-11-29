"""Operator configuration is simulated; no scans, systemd or live activation."""
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace

import pytest

from app import zap_profile as profile
from app.recommended_test_consumer import dispatch_readiness


@pytest.fixture(autouse=True)
def isolated_configuration(monkeypatch,tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv('UPTIP_ZAP_POLICY_VERSION',raising=False)
    monkeypatch.delenv('UPTIP_ZAP_POLICY_DIGEST',raising=False)


def approve(monkeypatch):
    monkeypatch.setenv('UPTIP_ZAP_POLICY_VERSION','2')
    monkeypatch.setenv('UPTIP_ZAP_POLICY_DIGEST',profile.authority(2)['digest'])


def job(version=2,**changes):
    values=dict(status='Queued',tool='OWASP ZAP',profile_id=profile.PROFILE_ID,
                profile_version=version,execution_plan=profile.plan('192.0.2.1',80,'http',version=version))
    return SimpleNamespace(**{**values,**changes})


def test_historical_policy_plan_and_digest_remain_unchanged(monkeypatch):
    old=profile.plan('192.0.2.1',80,'http');saved=deepcopy(old)
    assert profile.authority(1)['digest']=='26fa2755b673f7b55cbd2871772fecd34e5e5e9c7a6ada7b493514ff252b0f9f'
    assert profile.authority(1)['execution_enabled'] is False
    assert profile.activation()['policy']['version']==1
    assert not profile.integration_available() and not profile.dispatch_enabled(job().execution_plan)
    approve(monkeypatch)
    assert profile.integration_available() and profile.validate_plan(old)
    assert not profile.dispatch_enabled(old)
    assert old==saved and profile.authority(1)['execution_enabled'] is False
    assert profile.dispatch_enabled(job().execution_plan)


@pytest.mark.parametrize('version,digest',[
    (None,'correct'),('2',None),('1','correct'),('999','correct'),
    ('2','0'*64),('2','é'*64),('true','correct'),('2',''),
])
def test_partial_unknown_or_invalid_policy_fails_closed(monkeypatch,version,digest):
    if version is not None:monkeypatch.setenv('UPTIP_ZAP_POLICY_VERSION',version)
    if digest is not None:
        monkeypatch.setenv('UPTIP_ZAP_POLICY_DIGEST',profile.authority(2)['digest'] if digest=='correct' else digest)
    with pytest.raises(ValueError):profile.activation()
    assert not profile.integration_available()
    assert not dispatch_readiness(job(),boundary_enforced=True)


@pytest.mark.parametrize('version',[True,0,3,'2',None])
def test_unknown_policy_versions_cannot_validate(version):
    with pytest.raises(ValueError):profile.authority(version)
    assert not profile.validate_plan({**job().execution_plan,'profile_version':version})


@pytest.mark.parametrize('field,value',[
    ('target','192.0.2.2'),('port',443),('scheme','https'),('profile_version',1),
    ('policy_digest','0'*64),('parameter_digest','0'*64),('arguments',['-attack']),
])
def test_selected_policy_never_authorizes_mutated_plan(monkeypatch,field,value):
    approve(monkeypatch)
    candidate=job().execution_plan
    assert not profile.dispatch_enabled({**candidate,field:value})
    assert profile.dispatch_enabled(candidate)


def test_policy_mutation_is_rejected(monkeypatch):
    approve(monkeypatch)
    monkeypatch.setitem(profile.POLICY_V2,'redirects',True)
    assert not profile.integration_available() and not profile.dispatch_enabled(job(version=1).execution_plan)
    with pytest.raises(ValueError,match='integrity'):profile.authority(2)


def test_consumer_requires_boundary_tool_version_and_queued_state(monkeypatch):
    approve(monkeypatch)
    assert dispatch_readiness(job(),boundary_enforced=True)
    assert not dispatch_readiness(job(),boundary_enforced=False)
    for changes in ({'tool':'Nikto'},{'profile_version':1},{'status':'Blocked'},
                    {'status':'Running'},{'status':'Completed'}):
        assert not dispatch_readiness(job(**changes),boundary_enforced=True)
    monkeypatch.delenv('UPTIP_ZAP_POLICY_VERSION')
    monkeypatch.delenv('UPTIP_ZAP_POLICY_DIGEST')
    assert not dispatch_readiness(job(),boundary_enforced=True)


@pytest.mark.parametrize('version,selected,expected',[(1,True,'Queued'),(2,False,'Blocked')])
def test_historical_jobs_never_upgrade_and_revoked_v2_never_retries(monkeypatch,version,selected,expected):
    import app.recommended_test_runner as module
    if selected:approve(monkeypatch)
    current=job(version=version);events=[]
    class DB:
        def get(self,*args):return current
        def commit(self):pass
    @contextmanager
    def factory():yield DB()
    class Boundary:
        def restrict(self,*args):raise AssertionError('must not enter boundary or launch scanner')
    monkeypatch.setattr(module,'event',lambda db,job,kind,reason:events.append((kind,reason)))
    runner=module.RecommendedTestRunner(factory,object(),boundary=Boundary())
    saved=deepcopy(current.execution_plan)
    assert not runner.run('synthetic') and current.status==expected
    assert not runner.run('synthetic') and current.execution_plan==saved
    assert len(events)==(1 if expected=='Blocked' else 0)


def test_versioned_normalization_preserves_receipt_binding(monkeypatch):
    from hashlib import sha256
    import json
    from app.zap_normalizer import normalize
    candidate=job().execution_plan
    raw=json.dumps({'@version':'2.17.0','site':[]}).encode()
    receipt={'schema_version':1,'profile_id':profile.PROFILE_ID,
        'parameter_digest':candidate['parameter_digest'],'request_url':candidate['endpoint_preview'],
        'method':'GET','response_status':200,'redirects_followed':False,'passive_queue_drained':True,
        'report_sha256':sha256(raw).hexdigest()}
    assert normalize(raw,candidate,json.dumps(receipt).encode())[0]['type']=='zap_http_response'
    receipt['parameter_digest']=job(version=1).execution_plan['parameter_digest']
    with pytest.raises(ValueError):normalize(raw,candidate,json.dumps(receipt).encode())


@pytest.mark.parametrize('selection',['disabled','v2','invalid'])
def test_worker_logs_selected_policy_and_isolates_invalid_zap_configuration(monkeypatch,tmp_path,capsys,selection):
    from app import execution_worker as worker
    from app import nikto_network_boundary as network
    if selection=='v2':approve(monkeypatch)
    elif selection=='invalid':monkeypatch.setenv('UPTIP_ZAP_POLICY_VERSION','999')
    executable=tmp_path/'trusted-python-fixture';executable.write_bytes(b'synthetic no execution')
    monkeypatch.setattr(network,'trusted_tool',lambda value:str(executable))
    adapters=[]
    def resolve(tool,*args):
        adapter=SimpleNamespace(verify=lambda:None)
        adapters.append((tool,adapter));return adapter
    monkeypatch.setattr(worker,'resolve_adapter',resolve)
    monkeypatch.setattr(worker.signal,'signal',lambda *args:None)
    monkeypatch.setenv('UPTIP_WORKER_DATABASE_URL','postgresql+psycopg://uptip_worker@127.0.0.1/unused')
    class DatabaseBoundaryReached(Exception):pass
    def stop(*args,**kwargs):raise DatabaseBoundaryReached()
    monkeypatch.setattr(worker,'create_engine',stop)
    args=['--executable','/usr/bin/nmap','--sha256','a'*64,'--version','7.99',
          '--evidence-directory',str(tmp_path),'--enable-dispatch',
          '--zap-java','/trusted/java','--zap-java-sha256','b'*64,'--zap-installation-sha256','c'*64]
    with pytest.raises(DatabaseBoundaryReached):worker.main(args)
    output=capsys.readouterr().out
    assert adapters[0][0]=='Nmap' and any(tool=='OWASP ZAP' for tool,_ in adapters)
    if selection=='invalid':assert 'uptip_zap_unavailable' in output
    else:
        import json
        row=next(line for line in output.splitlines() if line.startswith('uptip_zap_runtime_verified '))
        value=json.loads(row.split(' ',1)[1]);assert value['execution_enabled']==(selection=='v2')
        assert value['policy_version']==(2 if selection=='v2' else 1)
