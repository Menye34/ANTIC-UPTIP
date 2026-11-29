"""Explicit operator-launched worker; never started by FastAPI or migrations."""
import argparse
import json
import signal
import socket
import sys
import time
from uuid import uuid4

from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from .config import get_settings
from .execution_orchestration import ExecutionRunner, recover_expired
from .execution_results import EvidenceStore
from .models import BaselineExecutionRequest
from .nmap_adapter import AdapterConfig
from .nikto_adapter import NiktoConfig
from .tool_adapter_registry import resolve_adapter
from .worker_diagnostics import diagnostics
from .recommended_test_consumer import pending_ids
from .recommended_test_queue import RecommendedTestJob
from .recommended_test_runner import RecommendedTestRunner
from .nikto_network_boundary import NamespaceBoundary, DnsNamespaceBoundary
from .nmap_adapter import AdapterUnavailable



def _worker_database_url():
    """Require a separately configured database identity for execution workers."""
    from sqlalchemy.engine import make_url

    import os

    raw = os.environ.get("UPTIP_WORKER_DATABASE_URL")

    if not raw:
        raise RuntimeError(
            "UPTIP_WORKER_DATABASE_URL must be configured for the execution worker."
        )

    url = make_url(raw)

    if url.drivername != "postgresql+psycopg":
        raise RuntimeError("Worker requires PostgreSQL with psycopg.")

    if url.username != "uptip_worker":
        raise RuntimeError(
            "Execution worker must authenticate as uptip_worker."
        )

    return raw


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # This read-only command does not load database settings or invoke Nmap.
    if argv == ['--diagnostics']:
        print(json.dumps(diagnostics(), sort_keys=True), flush=True)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--executable', required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--evidence-directory', required=True)
    parser.add_argument('--timeout', type=int, default=600)
    parser.add_argument('--output-limit', type=int, default=10*1024*1024)
    parser.add_argument('--safety-interval', type=float, default=5)
    parser.add_argument('--nikto-executable', help='Operator-pinned local Nikto executable')
    parser.add_argument('--nikto-sha256', help='SHA-256 of the pinned Nikto executable')
    parser.add_argument('--nikto-version', help='Expected installed Nikto version')
    parser.add_argument('--zap-java', help='Canonical operator-pinned Java executable for ZAP')
    parser.add_argument('--zap-java-sha256', help='Pinned Java SHA-256')
    parser.add_argument('--zap-installation-sha256', help='Pinned ZAP installation manifest digest')
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--enable-dispatch', action='store_true', help='Explicit operator opt-in; never grants authorization')
    parser.add_argument('--enable-udp', action='store_true', help='Only after separate Kali live UDP relay acceptance; never grants scope or consent')
    args = parser.parse_args(argv)
    if not args.enable_dispatch:
        parser.error('Dispatch requires explicit operator opt-in and independent runtime authorization.')
    print('uptip_worker_started ' + json.dumps(diagnostics(), sort_keys=True), flush=True)
    # Resolve adapters without granting authorization. Baseline and recommended
    # profiles retain independent consent, policy and runtime checks.
    adapter = resolve_adapter('Nmap', 'host-discovery', AdapterConfig(
        args.executable, args.sha256, args.version,
        args.timeout, args.output_limit, args.safety_interval))
    # Optional Nikto readiness probe. All three settings must be supplied
    # together; this never grants dispatch authorization or starts a scan.
    nikto_values = (args.nikto_executable, args.nikto_sha256, args.nikto_version)
    nikto = None
    boundary = NamespaceBoundary()
    if any(value is not None for value in nikto_values):
        if not all(nikto_values):
            parser.error('Nikto executable, sha256 and version must be configured together')
        try:
            nikto = resolve_adapter('Nikto', 'nikto-http-service-restricted', NiktoConfig(
                args.nikto_executable, args.nikto_sha256, args.nikto_version))
            nikto.boundary = boundary
            # Version probing is also disconnected from the host network.
            with boundary.restrict(None, None):
                nikto.verify()
            from .nikto_profile import activation
            selected = activation()['policy']
            print('uptip_nikto_adapter_verified ' + json.dumps({key: selected[key]
                for key in ('id','version','digest','execution_enabled')}, sort_keys=True), flush=True)
        except (AdapterUnavailable, ValueError) as exc:
            print('uptip_nikto_unavailable ' + type(exc).__name__ + ': ' + str(exc), flush=True)
            nikto = None
    store = EvidenceStore(args.evidence_directory)
    adapter.verify()  # Version only; no target or scan.
    # DNS uses the same configured Nmap binary and worker, but never bypasses
    # the recommended queue's exact-endpoint namespace containment.
    dns_adapter = resolve_adapter('Nmap', 'nmap-dns-identification', AdapterConfig(
        args.executable, args.sha256, args.version, min(args.timeout, 180),
        min(args.output_limit, 5 * 1024 * 1024), args.safety_interval))
    dns_boundary = DnsNamespaceBoundary()
    dns_adapter.boundary = dns_boundary
    udp_adapter = None
    if args.enable_udp:
        udp_adapter = resolve_adapter('Nmap', 'udp-discovery', AdapterConfig(
            args.executable, args.sha256, args.version, min(args.timeout,180),
            min(args.output_limit,5*1024*1024), min(args.safety_interval,1)))
        udp_adapter.verify()  # Disconnected version probe, not a scan.
    print('uptip_udp_dispatch ' + json.dumps({'operator_enabled':bool(udp_adapter)}, sort_keys=True), flush=True)
    zap_adapter = None
    from .zap_network_boundary import ZapNetworkBoundary
    zap_boundary = ZapNetworkBoundary()
    zap_values = (args.zap_java,args.zap_java_sha256,args.zap_installation_sha256)
    if any(value is not None for value in zap_values):
        if not all(zap_values):parser.error('All three ZAP pin settings must be supplied together')
        try:
            from hashlib import file_digest
            from .zap_adapter import ZapConfig,ZapRuntimeUnavailable
            from .nikto_network_boundary import trusted_tool,TOOLS
            python = trusted_tool(TOOLS['python'])
            with open(python,'rb') as stream:python_digest=file_digest(stream,'sha256').hexdigest()
            zap_adapter = resolve_adapter('OWASP ZAP','zap-http-passive',ZapConfig(
                python,python_digest,args.zap_java,args.zap_java_sha256,args.zap_installation_sha256))
            zap_adapter.boundary = zap_boundary
            zap_adapter.verify()  # Disconnected startup, version and shutdown only.
            from .zap_profile import activation as zap_activation
            selected_zap=zap_activation()['policy']
            print('uptip_zap_runtime_verified '+json.dumps({'version':'2.17.0',
                'policy_version':selected_zap['version'],'policy_digest':selected_zap['digest'],
                'execution_enabled':selected_zap['execution_enabled']}),flush=True)
        except (ValueError,OSError) as error:
            diagnostic=error.diagnostic if isinstance(error,ZapRuntimeUnavailable) else {'reason':'runtime_verification_failed'}
            print('uptip_zap_unavailable '+json.dumps(diagnostic,sort_keys=True),flush=True)
            zap_adapter = None
    stopped = False

    def stop(*_):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    engine = create_engine(_worker_database_url(), pool_pre_ping=True, hide_parameters=True, poolclass=NullPool,
        connect_args={'connect_timeout': 3, 'options': '-c statement_timeout=3000 -c lock_timeout=2000'})
    factory = sessionmaker(engine, expire_on_commit=False)
    worker_id = f'{socket.gethostname()}:{uuid4()}'
    # One dedicated connection holds a session advisory lock: at most one live
    # worker per database. If its connection is lost, this process fails closed.
    with engine.connect().execution_options(isolation_level='AUTOCOMMIT') as ownership:
        safe_role = ownership.scalar(text("""
            SELECT NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls)
            FROM pg_roles WHERE rolname=current_user
        """))
        if not safe_role:
            raise RuntimeError('A non-administrative dedicated worker database role is required.')
        if ownership.scalar(text("SELECT has_schema_privilege(current_user,'public','CREATE') OR has_database_privilege(current_user,current_database(),'CREATE')")):
            raise RuntimeError('Worker role must not have schema or database creation privileges.')
        for table in ('assessments', 'users', 'assessment_start_authorizations', 'execution_attempts',
                      'scanner_evidence', 'execution_events', 'security_observations', 'result_processing_outcomes',
                      'service_discovery_consents', 'service_discovery_revocations',
                      'recommended_test_jobs', 'recommended_test_events'):
            unsafe = ownership.scalar(text("""
                SELECT pg_has_role(current_user, c.relowner, 'MEMBER')
                    OR has_table_privilege(current_user, c.oid, 'DELETE,TRUNCATE,TRIGGER')
                FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                WHERE n.nspname='public' AND c.relname=:table
            """), {'table': table})
            if unsafe is not False:
                raise RuntimeError('Worker role has destructive or unverifiable database privileges.')
        if not ownership.scalar(text('SELECT pg_try_advisory_lock(873248901)')):
            raise RuntimeError('An execution worker already holds the database worker lock.')
        def unhealthy():
            if stopped:
                return True
            try:
                ownership.execute(text('SELECT 1'))
                return False
            except Exception:
                return True
        runner = ExecutionRunner(factory, adapter, store, worker_id, unhealthy)
        udp_runner = ExecutionRunner(factory, udp_adapter, store, worker_id, unhealthy) if udp_adapter else None
        recommended_runner = RecommendedTestRunner(factory, nikto, boundary=boundary, stopping=unhealthy) if nikto else None
        dns_runner = RecommendedTestRunner(factory, dns_adapter, boundary=dns_boundary, stopping=unhealthy)
        zap_runner = RecommendedTestRunner(factory,zap_adapter,boundary=zap_boundary,stopping=unhealthy) if zap_adapter else None
        while not stopped:
            ownership.execute(text('SELECT 1'))
            recover_expired(factory)
            # An uncertain Nikto process is not made safe by restarting a worker.
            with factory() as db:
                uncertain = db.scalar(select(RecommendedTestJob.id).where(RecommendedTestJob.status == 'Running').limit(1))
            if uncertain:
                if args.once: break
                time.sleep(1)
                continue
            with factory() as db:
                requests = db.execute(select(BaselineExecutionRequest.id, BaselineExecutionRequest.profile_id)
                    .where(BaselineExecutionRequest.status == 'Queued')
                    .order_by(BaselineExecutionRequest.created_at, BaselineExecutionRequest.id).limit(100)).all()
            for request_id, profile_id in requests:
                if stopped:
                    break
                selected_runner = udp_runner if profile_id == 'udp-discovery' else runner
                if selected_runner:
                    selected_runner.run(request_id)
            if recommended_runner or dns_runner or zap_runner:
                with factory() as db: recommended_ids = pending_ids(db)
                for recommended_id in recommended_ids:
                    if unhealthy(): break
                    with factory() as db:
                        job = db.get(RecommendedTestJob, recommended_id)
                        is_dns = job is not None and job.tool == 'Nmap' and job.profile_id == 'nmap-dns-identification'
                        is_zap = job is not None and job.tool == 'OWASP ZAP' and job.profile_id == 'zap-http-passive'
                    runner_for_job = zap_runner if is_zap else dns_runner if is_dns else recommended_runner
                    if runner_for_job:
                        runner_for_job.run(recommended_id)
            if args.once:
                break
            for _ in range(20):
                if stopped:
                    break
                time.sleep(.25)


if __name__ == '__main__':
    main()
