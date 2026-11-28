"""Release-owned Nmap execution/processing registrations.

Registration describes an implementation, not permission to dispatch it. Scope,
consent, lifecycle and live ownership checks remain at the execution boundary.
Historical identities must retain their original plans and processor versions.
"""
from dataclasses import dataclass
from typing import Callable

from .dispatch_policy import validate_plan as validate_host_plan
from .nmap_service_profile import validate_plan as validate_service_plan
from .nmap_tcp_service_profile import validate_plan as validate_expanded_service_plan
from .nmap_udp_profile import validate_plan as validate_udp_plan


@dataclass(frozen=True)
class NmapProfile:
    profile_id: str
    version: int
    processor: str
    processor_version: str
    observation_type: str
    validate_plan: Callable[[dict], bool]

    def observations(self, content, parameters):
        # Import lazily: persistence uses the registry to select its parser.
        from .execution_results import parse_discovery, parse_services

        if not self.validate_plan(parameters):
            raise ValueError('invalid_service_plan' if self.observation_type == 'service_discovery'
                             else 'invalid_host_plan')
        if self.observation_type == 'host_discovery':
            return [parse_discovery(content, parameters['target'])]
        if self.observation_type == 'service_discovery':
            return parse_services(content, parameters['target'], parameters['ports'],
                                  profile_version=self.version)
        if self.observation_type == 'udp_port_discovery':
            from .udp_results import parse_udp
            return parse_udp(content, parameters['target'], parameters['ports'])
        raise ValueError('unsupported_nmap_result_processor')


PROFILES = (
    NmapProfile('network-discovery', 2, 'nmap-host-discovery', '2',
                'host_discovery', validate_host_plan),
    NmapProfile('service-discovery', 1, 'nmap-service-discovery', '1',
                'service_discovery', validate_service_plan),
    NmapProfile('service-discovery', 2, 'nmap-service-discovery', '2',
                'service_discovery', validate_expanded_service_plan),
    NmapProfile('udp-discovery',1,'nmap-udp-port-discovery','1',
                'udp_port_discovery',validate_udp_plan),
)


def service_profile(version):
    """Select immutable service policy implementation, never a client module path."""
    from . import nmap_service_profile, nmap_tcp_service_profile
    if type(version) is not int:
        raise ValueError('unsupported_nmap_profile')
    if version == 1:
        return nmap_service_profile
    if version == 2:
        return nmap_tcp_service_profile
    raise ValueError('unsupported_nmap_profile')


def resolve(profile_id, version):
    if type(profile_id) is str and type(version) is int:
        for profile in PROFILES:
            if (profile.profile_id, profile.version) == (profile_id, version):
                return profile
    raise ValueError('unsupported_nmap_profile')


def validate_plan(candidate):
    if not isinstance(candidate, dict):
        return False
    try:
        profile = resolve(candidate.get('profile_id'), candidate.get('profile_version'))
        return profile.validate_plan(candidate)
    except (KeyError, TypeError, ValueError):
        return False
