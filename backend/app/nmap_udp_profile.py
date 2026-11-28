"""Release-owned UDP port discovery; independent of all TCP consent/policies."""
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network
from .baseline_catalog import fingerprint

PROFILE_ID = 'udp-discovery'
CAPABILITY = 'udp-discovery'
PORTS = (53, 123, 161)
POLICY = {'id':'uptip-udp-port-discovery','version':1,'profile_id':PROFILE_ID,
    'profile_version':1,'tool':'Nmap','activity':'UDP Discovery','purpose':'dispatch',
    'capability':CAPABILITY,'max_ports':3,'max_processes':1,'max_seconds':180,
    'max_output_bytes':5*1024*1024,'runtime_interval_seconds':1,
    'network_boundary':'independent-rootless-udp-gateway-v1',
    'arguments':['--privileged','--send-ip','-sU','-Pn','-n','--max-retries','1',
                 '--max-parallelism','1','--max-rate','5','--host-timeout','120s','-oX','-'],
    'allowed_udp_ports':list(PORTS),'scripts':False,'service_detection':False}
_DIGEST = fingerprint(POLICY)


def authority():
    if fingerprint(POLICY)!=_DIGEST or PORTS!=(53,123,161):
        raise ValueError('udp_policy_integrity_invalid')
    return {**deepcopy(POLICY),'digest':_DIGEST}


def canonical_ports(ports):
    if (not isinstance(ports,(list,tuple)) or not 1<=len(ports)<=3
            or any(type(p) is not int or p not in PORTS for p in ports)
            or len(set(ports))!=len(ports)):
        raise ValueError('supported_explicit_udp_ports_required')
    return sorted(ports)


def plan(target, ports=PORTS):
    address=IPv4Address(target)
    if (not isinstance(target,str) or str(address)!=target or address.is_loopback
            or address.is_multicast or address.is_unspecified or int(address)==0xffffffff
            or address in IPv4Network('198.18.0.0/30') or address in IPv4Network('10.0.2.0/24')):
        raise ValueError('udp_target_unsupported')
    ports=canonical_ports(ports)
    policy=authority()
    value={'target':target,'ports':ports,'transport':'udp','profile_id':PROFILE_ID,
           'profile_version':1,'policy_digest':policy['digest']}
    return {**value,'parameter_digest':fingerprint(value),
            'arguments':[*policy['arguments'],'-p',','.join(map(str,ports))]}


def validate_plan(candidate):
    try:return isinstance(candidate,dict) and candidate==plan(candidate['target'],candidate['ports'])
    except (ValueError,TypeError,KeyError):return False
