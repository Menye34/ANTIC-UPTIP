"""Bounded passive HTTP-response assessment; disabled pending Kali acceptance.

This is not a web-application identity assertion, crawler or active scan policy.
"""
from copy import deepcopy
from ipaddress import IPv4Address, IPv4Network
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


def authority():
    if fingerprint(POLICY) != _DIGEST:
        raise ValueError('zap_profile_integrity_invalid')
    return {**deepcopy(POLICY), 'digest': _DIGEST}


def activation():
    return {'policy': authority()}


def integration_available():
    return authority()['execution_enabled'] is True


def plan(target, port, service):
    ip = IPv4Address(target)
    if (type(target) is not str or str(ip) != target or ip.is_loopback or ip.is_multicast
            or ip.is_unspecified or int(ip) == 0xffffffff or ip in IPv4Network('10.0.2.0/24')
            or type(port) is not int or not 1 <= port <= 65535 or port == 53
            or service not in ('http', 'https')):
        raise ValueError('zap_endpoint_unsupported')
    policy = authority()
    value = {'target': target, 'port': port, 'scheme': service, 'transport': 'tcp',
             'profile_id': PROFILE_ID, 'profile_version': 1, 'policy_digest': policy['digest']}
    return {**value, 'parameter_digest': fingerprint(value),
            'endpoint_preview': f'{service}://{target}:{port}/'}


def validate_plan(candidate):
    try:
        return (isinstance(candidate, dict) and type(candidate.get('profile_version')) is int
                and candidate == plan(candidate['target'], candidate['port'], candidate['scheme']))
    except (ValueError, TypeError, KeyError):
        return False


def dispatch_enabled(candidate):
    return integration_available() and validate_plan(candidate)
