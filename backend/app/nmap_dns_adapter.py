"""Pinned Nmap executable under the existing exact TCP endpoint containment."""
from pathlib import Path
from .nmap_adapter import NmapAdapter, AdapterUnavailable
from .nmap_dns_profile import authority, validate_plan


class DnsNmapAdapter(NmapAdapter):
    def __init__(self, config, *, boundary=None):
        if config.timeout > 180 or config.output_limit > 5 * 1024 * 1024:
            raise AdapterUnavailable('dns_executor_limits_invalid')
        super().__init__(config)
        self.boundary = boundary

    def validate_execution_plan(self, plan):
        return validate_plan(plan)

    def launch_context(self, plan, version_probe):
        if self.boundary is None:
            raise AdapterUnavailable('dns_network_boundary_required')
        return self.boundary.launch_context(None if version_probe else plan)

    def command(self, plan, version_probe):
        if version_probe:
            return [self.config.executable, '--version']
        if not validate_plan(plan):
            raise AdapterUnavailable('invalid_dns_plan')
        # Fixed data root; no analyst script paths, script arguments or plugins.
        for name in ('/usr/share/nmap', '/usr/share/nmap/scripts',
                     '/usr/share/nmap/nselib', '/usr/share/nmap/scripts/dns-nsid.nse'):
            path = Path(name)
            try:
                info = path.stat()
                if path.is_symlink() or info.st_uid != 0 or info.st_mode & 0o022:
                    raise AdapterUnavailable('dns_script_data_untrusted')
            except OSError:
                raise AdapterUnavailable('dns_script_data_unavailable') from None
        return [self.config.executable, '--datadir', '/usr/share/nmap',
                *authority()['arguments'], plan['target']]
