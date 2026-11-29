"""Versioned passive HTTP policy; activation requires exact operator selection.

This is not a web-application identity assertion, crawler or active scan policy.
"""
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network
from hmac import compare_digest
import re
from .baseline_catalog import fingerprint

PROFILE_ID = 'zap-http-passive'
CAPABILITY = 'http-response-passive-assessment'
POLICY = {
    'id': 'uptip-zap-http-passive', 'version': 1, 'profile_id': PROFILE_ID,
    'profile_version': 1, 'tool': 'OWASP ZAP', 'activity': 'HTTP Response Passive Assessment',
    'capability': CAPABILITY, 'scanner_version': '2.17.0', 'execution_enabled': False,
    'network_boundary': 'exact_ipv4_tcp_endpoint_private_workspace',
    'max_processes': 1, 'max_seconds': 180, 'max_output_bytes': 5*1024*1024,
    'max_heap_mib': 512, 'workspace_mib': 256, 'requests': 1, 'method': 'GET',
    'path': '/', 'redirects': False, 'spider': False, 'active_scan': False,
    'authentication': False, 'analyst_scripts': False, 'addon_downloads': False,
}
_DIGEST = fingerprint(POLICY)
# Keep the historical disabled policy and every v1 plan/digest unchanged.
POLICY_V2 = {**deepcopy(POLICY), 'version': 2, 'profile_version': 2,
    'execution_enabled': True, 'runtime_revision': 'zap-bounded-readiness-v2',
    'startup_seconds': 60, 'workflow_seconds': 150,
    'max_address_space_mib': 3072, 'max_metaspace_mib': 192,
    'max_class_space_mib': 64, 'max_code_cache_mib': 64,
    'max_direct_memory_mib': 64, 'thread_stack_kib': 512,
    'garbage_collector': 'SerialGC', 'unix_ipc': 'anonymous_stream_socketpair_only'}
_DIGEST_V2 = fingerprint(POLICY_V2)


def authority(version=1):
    if type(version) is not int or version not in (1,2):
        raise ValueError('zap_policy_version_unsupported')
    policy,digest = (POLICY,_DIGEST) if version == 1 else (POLICY_V2,_DIGEST_V2)
    if fingerprint(policy) != digest:
        raise ValueError('zap_profile_integrity_invalid')
    return {**deepcopy(policy), 'digest': digest}


def activation():
    # Same trusted settings mechanism as Nikto; no application DB is needed.
    from pydantic_settings import BaseSettings, SettingsConfigDict
    class ZapPolicySettings(BaseSettings):
        model_config = SettingsConfigDict(env_file='.env',env_prefix='UPTIP_',extra='ignore')
        zap_policy_version: int | None = None
        zap_policy_digest: str | None = None
    settings=ZapPolicySettings()
    version,digest=settings.zap_policy_version,settings.zap_policy_digest
    if version is None and digest is None:return {'policy':authority(1)}
    if version != 2:raise ValueError('zap_policy_activation_invalid')
    policy=authority(version)
    if (not isinstance(digest,str) or not re.fullmatch('[a-f0-9]{64}',digest)
            or not compare_digest(digest,policy['digest'])):
        raise ValueError('zap_policy_activation_invalid')
    return {'policy':policy}


def integration_available():
    try:
        selected=activation()['policy']
        return selected['version']==2 and selected['execution_enabled'] is True
    except (ValueError,TypeError):return False


def plan(target, port, service, *, version=1):
    ip = IPv4Address(target)
    if (type(target) is not str or str(ip) != target or ip.is_loopback or ip.is_multicast
            or ip.is_unspecified or int(ip) == 0xffffffff or ip in IPv4Network('10.0.2.0/24')
            or type(port) is not int or not 1 <= port <= 65535 or port == 53
            or service not in ('http', 'https')):
        raise ValueError('zap_endpoint_unsupported')
    policy = authority(version)
    value = {'target': target, 'port': port, 'scheme': service, 'transport': 'tcp',
             'profile_id': PROFILE_ID, 'profile_version': policy['version'], 'policy_digest': policy['digest']}
    return {**value, 'parameter_digest': fingerprint(value),
            'endpoint_preview': f'{service}://{target}:{port}/'}


def validate_plan(candidate):
    try:
        return (isinstance(candidate, dict) and type(candidate.get('profile_version')) is int
                and candidate == plan(candidate['target'], candidate['port'], candidate['scheme'],version=candidate['profile_version']))
    except (ValueError, TypeError, KeyError):
        return False


def dispatch_enabled(candidate):
    try:
        selected=activation()['policy']
        return (selected['execution_enabled'] is True and selected['version']==2
                and validate_plan(candidate) and candidate['profile_version']==2
                and candidate['policy_digest']==selected['digest'])
    except (ValueError,TypeError,KeyError):return False
