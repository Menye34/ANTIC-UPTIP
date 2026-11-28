"""UDP scheduling facts reviewed explicitly at Start, never TCP approval reuse."""
from copy import deepcopy
from . import nmap_udp_profile as profile
from .baseline_catalog import fingerprint

POLICY={'id':'uptip-udp-scheduling','version':1,'purpose':'schedule_only',
        'required_capability':profile.CAPABILITY,'authorized_udp_ports':list(profile.PORTS),
        'dependencies':['network-discovery']}
_DIGEST=fingerprint(POLICY)


def policy():
    if fingerprint(POLICY)!=_DIGEST:raise ValueError('udp_scheduling_policy_integrity_invalid')
    return {**deepcopy(POLICY),'digest':_DIGEST,'dispatch_policy_digest':profile.authority()['digest']}


def prepare(host):
    value={**deepcopy(host),'host_preparation':deepcopy(host),'scheduling_policy':policy(),
           'profile_digest':profile.authority()['digest'],'required_capability':profile.CAPABILITY,
           'authorized_udp_ports':list(profile.PORTS),'dependencies':['network-discovery'],
           'plan':profile.plan(host['target_value'])}
    value['parameter_digest']=value['plan']['parameter_digest']
    value.pop('fingerprint',None);value['fingerprint']=fingerprint(value)
    return value


def validate(value):
    from .scheduling_policy import validate_preparation
    try:
        return validate_preparation(value['host_preparation']) and value==prepare(value['host_preparation'])
    except (KeyError,ValueError,TypeError,RecursionError):return False
