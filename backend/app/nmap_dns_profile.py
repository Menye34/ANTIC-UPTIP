"""Release-owned DNS metadata identification, exact IPv4/TCP 53 only.

dns-nsid makes nonrecursive id.server/version.bind queries to the selected
endpoint. This is identification, not a vulnerability or recursion assessment.
"""
from copy import deepcopy
from ipaddress import IPv4Address
from .baseline_catalog import fingerprint

PROFILE_ID = 'nmap-dns-identification'
POLICY = {
    'id': 'uptip-nmap-dns-identification', 'version': 1, 'profile_id': PROFILE_ID,
    'profile_version': 1, 'tool': 'Nmap', 'activity': 'DNS Service Identification',
    'capability': 'tcp-service-discovery', 'execution_enabled': True,
    'network_boundary': 'exact_ipv4_tcp_endpoint', 'max_processes': 1,
    'data_directory': '/usr/share/nmap',
    'max_seconds': 180, 'max_output_bytes': 5 * 1024 * 1024,
    'arguments': ['-sT', '-Pn', '-n', '-p', '53', '--script', 'dns-nsid',
                  '--script-timeout', '15s', '--max-retries', '1',
                  '--max-parallelism', '1', '--max-rate', '5',
                  '--host-timeout', '60s', '-oX', '-'],
}
_DIGEST = fingerprint(POLICY)


def authority():
    if fingerprint(POLICY) != _DIGEST:
        raise ValueError('dns_profile_integrity_invalid')
    return {**deepcopy(POLICY), 'digest': _DIGEST}


def activation():
    return {'policy': authority()}


def integration_available():
    try:
        return authority()['execution_enabled'] is True
    except ValueError:
        return False


def plan(target, port, service):
    address = IPv4Address(target)
    if (not isinstance(target, str) or str(address) != target or address.is_multicast
            or address.is_unspecified or type(port) is not int or port != 53 or service != 'domain'):
        raise ValueError('dns_endpoint_unsupported')
    policy = authority()
    identity = {'target': target, 'port': port, 'scheme': 'dns', 'transport': 'tcp',
                'profile_id': PROFILE_ID, 'profile_version': 1, 'policy_digest': policy['digest']}
    return {**identity, 'parameter_digest': fingerprint(identity),
            'endpoint_preview': f'tcp://{target}:53'}


def validate_plan(candidate):
    try:
        return candidate == plan(candidate['target'], candidate['port'], 'domain')
    except (ValueError, TypeError, KeyError):
        return False


def dispatch_enabled(candidate):
    return integration_available() and validate_plan(candidate)
