"""ZAP per-job supervisor; reuses process groups, safety callbacks and limits."""
from dataclasses import dataclass, replace
from hashlib import file_digest
from pathlib import Path

from .baseline_catalog import fingerprint
from .nikto_network_boundary import ENV, trusted_tool
from .nmap_adapter import SupervisedToolAdapter, AdapterUnavailable
from .zap_profile import validate_plan
from .zap_runtime import PROGRAM


class ZapRuntimeUnavailable(AdapterUnavailable):
    def __init__(self,outcome):
        import json
        diagnostic={'stage':'unverified','reason':'runtime_unverified','java_exit':None}
        try:
            value=json.loads(outcome.stderr) if len(outcome.stderr)<=4096 else {}
            if (isinstance(value,dict) and value.get('stage') in ('java_start','api_ready','version','request','passive_wait','report','report_read','shutdown')
                    and value.get('reason') in ('runtime_unverified','jvm_memory_limit','jvm_option_unsupported',
                        'runtime_permission_denied','unexpected_workspace_write','workspace_limit',
                        'startup_timeout','java_exited','version_mismatch','runtime_deadline','api_response_invalid')
                    and (value.get('java_exit') is None or type(value.get('java_exit')) is int)):
                diagnostic={key:value.get(key) for key in diagnostic}
                flags=value.get('failure_flags')
                if (isinstance(flags,list) and len(flags)<=5 and all(isinstance(flag,str) and flag in
                        ('jvm_memory_limit','jvm_option_unsupported','runtime_permission_denied',
                         'unexpected_workspace_write','workspace_limit') for flag in flags)):
                    diagnostic['failure_flags']=list(dict.fromkeys(flags))
                for key in ('elapsed_ms','ready_attempts'):
                    if type(value.get(key)) is int and 0<=value[key]<=1000000:
                        diagnostic[key]=value[key]
                if value.get('api_error') in (None,'connection_refused','timeout','transport_error'):
                    diagnostic['api_error']=value.get('api_error')
                if value.get('api_status') is None or (type(value.get('api_status')) is int and 100<=value['api_status']<=599):
                    diagnostic['api_status']=value.get('api_status')
        except (ValueError,TypeError):pass
        self.diagnostic=diagnostic
        super().__init__('zap_runtime_unverified')


def trusted_file(path):
    resolved=Path(path).resolve(strict=True)
    for item in (resolved,*resolved.parents):
        info=item.stat()
        if info.st_uid!=0 or info.st_mode & 0o022:raise AdapterUnavailable('zap_installation_untrusted')
    if not resolved.is_file():raise AdapterUnavailable('zap_installation_untrusted')
    return resolved


def installation_digest(directory='/usr/share/zaproxy'):
    root=Path(directory)
    if str(root.resolve(strict=True))!=str(root) or not root.is_dir():
        raise AdapterUnavailable('zap_installation_untrusted')
    rows=[];total=0
    for path in sorted(root.rglob('*')):
        if path.is_dir():
            if path.is_symlink():raise AdapterUnavailable('zap_installation_untrusted')
            info=path.stat()
            if info.st_uid!=0 or info.st_mode & 0o022:raise AdapterUnavailable('zap_installation_untrusted')
            continue
        resolved=trusted_file(path);total+=resolved.stat().st_size
        if len(rows)>=5000 or total>1024*1024*1024:raise AdapterUnavailable('zap_installation_limit')
        with resolved.open('rb') as stream:digest=file_digest(stream,'sha256').hexdigest()
        rows.append((str(path.relative_to(root)),str(resolved),digest))
    if not rows or not (root/'zap-2.17.0.jar').is_file():raise AdapterUnavailable('zap_installation_unavailable')
    return fingerprint(rows)


@dataclass(frozen=True)
class ZapConfig:
    executable: str
    sha256: str
    java: str
    java_sha256: str
    installation_sha256: str
    version: str='2.17.0'
    installation: str='/usr/share/zaproxy'
    timeout: int=180
    output_limit: int=5*1024*1024
    safety_interval: float=1

    def __post_init__(self):
        import re
        if (self.version!='2.17.0' or self.installation!='/usr/share/zaproxy'
                or any(not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v)
                       for v in (self.sha256,self.java_sha256,self.installation_sha256))
                or type(self.timeout) is not int or not 1<=self.timeout<=180
                or type(self.output_limit) is not int or not 1<=self.output_limit<=5*1024*1024
                or not 0<self.safety_interval<=1):raise AdapterUnavailable('zap_configuration_invalid')


class ZapAdapter(SupervisedToolAdapter):
    def __init__(self,config,*,boundary=None):
        super().__init__(config);self.boundary=boundary;self._probe=False

    def check_installation(self):
        java=trusted_file(self.config.java)
        if str(java)!=self.config.java:raise AdapterUnavailable('zap_java_canonical_path_required')
        # Reuse the same capability-free/trusted-binary checks for Java too.
        if trusted_tool(str(java))!=str(java):raise AdapterUnavailable('zap_java_untrusted')
        with java.open('rb') as stream:
            if file_digest(stream,'sha256').hexdigest()!=self.config.java_sha256:
                raise AdapterUnavailable('zap_java_digest_mismatch')
        if installation_digest(self.config.installation)!=self.config.installation_sha256:
            raise AdapterUnavailable('zap_installation_digest_mismatch')

    def validate_execution_plan(self,plan):
        return (self._probe and plan is None) or validate_plan(plan)

    def launch_context(self,plan,version_probe):
        if self.boundary is None:raise AdapterUnavailable('zap_network_boundary_required')
        return self.boundary.launch_context(None if self._probe else plan)

    def command(self,plan,version_probe):
        if not self.validate_execution_plan(plan):raise AdapterUnavailable('invalid_zap_plan')
        if self.boundary is None or not self.boundary.workspace:raise AdapterUnavailable('zap_workspace_required')
        config={'java':self.config.java,'jar':self.config.installation+'/zap-2.17.0.jar',
                'install':self.config.installation,'workspace':self.boundary.workspace,
                'version_probe':self._probe,'plan':plan,'environment':self.environment()}
        return [self.config.executable,'-I','-c','CONFIG='+repr(config)+'\n'+PROGRAM]

    def environment(self):return dict(ENV)

    def run(self,plan,*,safe,launched,**kwargs):
        self.check_installation()
        outcome=super().run(plan,safe=safe,launched=launched,**kwargs)
        try:self.check_installation()
        except (ValueError,OSError):
            return replace(outcome,partial=True,reason='zap_installation_changed')
        return outcome

    def verify(self):
        if self.boundary is None:raise AdapterUnavailable('zap_network_boundary_required')
        with self.boundary.restrict(None,None):
            self._probe=True
            try:
                result=self.run(None,safe=lambda:self.boundary.enforced,launched=lambda _:None)
            finally:self._probe=False
        if (not result.terminated or result.partial or result.exit_code!=0
                or result.stdout.strip()!=b'UPTIP ZAP version 2.17.0'):
            raise ZapRuntimeUnavailable(result)
