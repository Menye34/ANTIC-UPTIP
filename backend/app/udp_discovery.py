"""Independent UDP consent binding using the existing host/scope/worker checks."""
from datetime import datetime,timezone,timedelta
from uuid import UUID,uuid4
from .baseline_catalog import fingerprint
from . import nmap_udp_profile as profile
from . import udp_start_preparation as scheduling
from .models import BaselineExecutionRequest,ServiceDiscoveryConsent,ServiceDiscoveryRevocation,AssessmentStartAuthorization
from .dispatch_verification import DispatchDenied,DispatchDeferred


def preparation(db,host):
    from .service_discovery import source_context
    assessment,target,lineage=source_context(db,host,profile.CAPABILITY)
    return {'schema_version':1,'purpose':'explicit_udp_discovery','assessment_id':str(assessment.id),
            'target_id':str(target.id),'host_request_id':str(host.id),
            'start_authorization_id':str(host.authorization_id),**lineage,
            'policy':profile.authority(),'plan':profile.plan(target.normalized_value)}


def queue(db,authorization,activity,requests):
    prep=activity.get('scheduling_preparation')
    if (not scheduling.validate(prep) or activity.get('status')!='resolved'
            or activity.get('profile_id')!=profile.PROFILE_ID or activity.get('version')!=1
            or activity.get('tool')!='Nmap' or activity.get('activity')!='UDP Discovery'
            or activity.get('profile_digest')!=profile.authority()['digest']
            or prep['assessment_id']!=str(authorization.assessment_id)
            or prep['target_id']!=activity['target_id']
            or prep['evaluation_id']!=activity['evaluation_id']
            or prep['evaluation_fingerprint']!=activity['evaluation_fingerprint']):
        raise ValueError('udp_scheduling_preparation_invalid')
    host=next((r for r in requests if str(r.target_id)==activity['target_id'] and r.profile_id=='network-discovery'),None)
    if host is None or host.authorized_activity['scheduling_preparation']!=prep['host_preparation']:
        raise ValueError('udp_host_consent_binding_invalid')
    db.flush();current=preparation(db,host)
    if current['plan']!=prep['plan']:raise ValueError('udp_reviewed_plan_changed')
    now=authorization.confirmed_at.astimezone(timezone.utc);expiry=now+timedelta(hours=1)
    snapshot={'schema_version':1,'actor_id':str(authorization.actor_id),'confirmed':True,
              'expires_at':expiry.isoformat(),'preparation':current,'source':'udp_assessment_start',
              'reviewed_preparation':prep}
    digest=fingerprint(snapshot)
    request=BaselineExecutionRequest(id=uuid4(),assessment_id=authorization.assessment_id,
        authorization_id=authorization.id,target_id=host.target_id,profile_id=profile.PROFILE_ID,
        profile_version=1,tool='Nmap',activity='UDP Discovery',status='Queued',
        authorized_activity={'target_value':prep['target_value'],'udp_consent_digest':digest,
            'scheduling_preparation':{'plan':current['plan'],'parameter_digest':current['plan']['parameter_digest']}})
    db.add(request);db.flush()
    db.add(ServiceDiscoveryConsent(request_id=request.id,assessment_id=authorization.assessment_id,
        target_id=host.target_id,actor_id=authorization.actor_id,idempotency_key=request.id,
        snapshot=snapshot,digest=digest,created_at=now,expires_at=expiry))
    db.flush();return request


def verify_udp(db,request,*,attempt=None,worker_id=None,claim_id=None):
    def require(condition,code):
        if not condition:raise DispatchDenied(code)
    require(request.profile_id==profile.PROFILE_ID and request.profile_version==1
            and type(request.profile_version) is int and request.tool=='Nmap'
            and request.activity=='UDP Discovery' and request.status in ('Queued','Running'),'unsupported_udp_request')
    consent=db.get(ServiceDiscoveryConsent,request.id);now=datetime.now(timezone.utc)
    require(consent is not None and consent.assessment_id==request.assessment_id
            and consent.target_id==request.target_id and consent.created_at<=now<consent.expires_at
            and db.get(ServiceDiscoveryRevocation,request.id) is None,'udp_consent_missing_expired_or_revoked')
    saved=consent.snapshot
    require(isinstance(saved,dict) and fingerprint(saved)==consent.digest and saved.get('schema_version')==1
            and saved.get('source')=='udp_assessment_start' and saved.get('confirmed') is True
            and saved.get('actor_id')==str(consent.actor_id)
            and saved.get('expires_at')==consent.expires_at.astimezone(timezone.utc).isoformat(),'udp_consent_integrity_invalid')
    prep=saved.get('preparation');reviewed=saved.get('reviewed_preparation')
    require(isinstance(prep,dict) and scheduling.validate(reviewed),'udp_preparation_invalid')
    host=db.get(BaselineExecutionRequest,UUID(prep['host_request_id']))
    auth=db.get(AssessmentStartAuthorization,request.authorization_id)
    require(host is not None and host.assessment_id==request.assessment_id and host.target_id==request.target_id
            and host.authorization_id==request.authorization_id and auth is not None
            and auth.actor_id==consent.actor_id,'udp_host_lineage_invalid')
    matches=[a for a in auth.snapshot.get('eligible_activities',[]) if a.get('target_id')==str(request.target_id)
             and a.get('profile_id')==profile.PROFILE_ID]
    require(len(matches)==1 and matches[0].get('scheduling_preparation')==reviewed
            and matches[0].get('tool')=='Nmap' and matches[0].get('activity')=='UDP Discovery'
            and type(matches[0].get('version')) is int and matches[0]['version']==1
            and matches[0].get('profile_digest')==profile.authority()['digest']
            and prep.get('plan')==reviewed['plan'],'udp_reviewed_consent_binding_invalid')
    if host.status in ('Queued','Running'):raise DispatchDeferred('host_discovery_dependency_pending')
    require(host.status=='Completed','host_discovery_dependency_unsatisfied')
    current=preparation(db,host)
    require(current==prep and profile.validate_plan(prep['plan']),'udp_current_preparation_stale')
    expected={'target_value':prep['plan']['target'],'udp_consent_digest':consent.digest,
              'scheduling_preparation':{'plan':prep['plan'],'parameter_digest':prep['plan']['parameter_digest']}}
    require(request.authorized_activity==expected,'udp_activity_binding_invalid')
    if attempt is not None:
        require(attempt.request_id==request.id and attempt.worker_id==worker_id and attempt.claim_id==claim_id
                and attempt.status in ('Claimed','Running') and attempt.lease_expires_at>now
                and type(attempt.timeout_seconds) is int and 1<=attempt.timeout_seconds<=180
                and attempt.cancellation_requested_at is None and attempt.parameters==prep['plan']
                and attempt.parameter_digest==prep['plan']['parameter_digest'],'worker_ownership_invalid')
    return {'dispatch_policy':profile.authority(),'start_authorization_id':str(auth.id),
            'start_snapshot_digest':prep['start_snapshot_digest'],'plan':prep['plan'],
            'scope_revision':prep['scope_revision'],'target_revision':prep['target_revision'],
            'tool_revision':prep['tool_revision'],'evaluation_id':prep['evaluation_id'],
            'evaluation_fingerprint':prep['evaluation_fingerprint'],
            'scheduling_policy_digest':scheduling.policy()['digest'],'execution_authorized':True}
