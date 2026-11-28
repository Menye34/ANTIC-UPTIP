"""Supervised Nmap UDP profile behind an independent exact-endpoint gateway."""
from dataclasses import replace

from .nmap_adapter import NmapAdapter, AdapterUnavailable
from .nikto_network_boundary import DnsNamespaceBoundary
from .nmap_udp_profile import validate_plan
from .udp_network_boundary import UdpNetworkBoundary


class UdpNmapAdapter(NmapAdapter):
    def __init__(self, config, *, boundary=None):
        if (not 1 <= config.timeout <= 180 or not 1 <= config.output_limit <= 5*1024*1024
                or not 0 < config.safety_interval <= 1):
            raise AdapterUnavailable('udp_executor_limits_invalid')
        super().__init__(config)
        self.boundary = boundary if boundary is not None else UdpNetworkBoundary()
        self.probe_boundary = DnsNamespaceBoundary()

    def validate_execution_plan(self, plan):
        return validate_plan(plan)

    def environment(self):
        # Only the contained child receives NET_RAW in its private user namespace.
        # The worker remains non-root and capability-free.
        return {'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','HOME':'/nonexistent'}

    def launch_context(self, plan, version_probe):
        if version_probe: return self.probe_boundary.launch_context(None)
        return self.boundary.launch_context(plan)

    def run(self, plan, *, safe, launched, version_probe=False, **kwargs):
        if version_probe:
            with self.probe_boundary.restrict(None, None):
                return super().run(None, safe=lambda: self.probe_boundary.enforced and safe(),
                                   launched=launched, version_probe=True, **kwargs)
        if not validate_plan(plan): raise AdapterUnavailable('invalid_udp_plan')
        outcome = None
        try:
            with self.boundary.restrict(plan['target'], plan['ports']):
                outcome = super().run(plan, safe=lambda: self.boundary.enforced and safe(),
                                      launched=launched, **kwargs)
            return outcome
        except AdapterUnavailable:
            if outcome is None: raise
            # Scanner may have finished, but uncertain helper teardown must not
            # be persisted as a successful, safely terminated operation.
            return replace(outcome, terminated=False, partial=True, reason='udp_gateway_cleanup_unverified')
