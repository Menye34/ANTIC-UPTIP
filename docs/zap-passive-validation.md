# ZAP passive candidate — verification and remaining gates

Base: `effd3caa7d86ee6894c20c6c516075dcd14cdfc5`.
Candidate branch: `feat/zap-passive-assessment`.

## Actual results

- Focused backend regressions: **341 passed, 183 skipped, 1 deselected,
  2 warnings**, zero failures in the final run. Skips need disposable PostgreSQL
  or explicit Kali scanner/containment opt-in. Warnings are the existing
  Starlette/httpx deprecation and TestingCompletionEvent collection warning.
- New ZAP tests: **44 passed**, **3 SQL/API cases skipped**, and **4 Kali cases
  skipped**. No real ZAP/JVM, containment, HTTP or HTTPS scan is claimed here.
- One existing test, test_nikto_workflow.py::test_worker_role_gets_only_required_column_privileges,
  initially failed during setup because the administrative disposable database
  configuration was absent. It was explicitly deselected in the final focused
  run, not counted as passing or changed to bypass its role checks. It remains
  required on a correctly configured disposable cluster.
- Full frontend suite on the isolated committed base plus only these frontend
  changes: **387 passed in 21 files**. This excludes the 40 unrelated pending
  dashboard/report files and their locally unavailable extra dependencies.
- TypeScript and Vite production build on that isolated checkout passed.
- ESLint on all five changed/new frontend files passed. Repository-wide lint
  is not claimed to pass; previously observed unrelated violations remain.
- Python compilation and git diff whitespace checks passed.
- Alembic still has one head: **0034**. No migration added, rewritten or applied.

## Scope and compatibility

HTTP service evidence now produces two distinct objectives: existing Nikto server
assessment and ZAP passive response assessment. Tests were updated to expect the
additional objective, not to suppress it. Nikto-specific workflow fixtures now
select Nikto explicitly instead of choosing an arbitrary recommendation by
position. Completion-only synthetic fixtures retain their deliberately fixed
Nikto objective; real multi-tool planning/persistence has separate coverage.
The shared statistics test also covers both objectives and preserves Pending and
Deferred blocking behavior. Existing Nikto recommendation identities are checked
against the original planner-v2 context/capability digest construction.

The new ZAP release is disabled. There is no operational worker restart, tool
activation, systemd change, database modification, external target scan, change
to existing Nikto activation or change to scanner recovery/completion policies.
All 40 archived pending source files were compared byte-for-byte and preserved;
they are excluded from this task commit.

## Acceptance still required

1. Kali private workspace, capability/socket/escape and disconnected ZAP 2.17.0
   startup/shutdown checks under the actual Java25 runtime.
2. Local-only HTTP passive scan and redirect/crawl negative controls.
3. HTTPS runtime acceptance; no claim of TLS compatibility from HTTP-only tests.
4. Three new SQL/API integration tests and existing worker privilege, consent,
   persistence, concurrency and completion regressions on disposable PostgreSQL18.4.
5. Actual-browser review of the existing recommendation and execution drawers.
6. Review a new execution-enabled release only after those gates pass. Never
   change the disabled v1 policy or seed operational jobs to bypass the gate.

Automatic conversion of ZAP alerts into consolidated Findings, active scanning,
crawling and authenticated application scanning are outside this first profile.
Original JSON and receipt-backed, unverified observations are implemented.

## Files changed

- `backend/app/baseline_maintenance.py`
- `backend/app/execution_worker.py`
- `backend/app/nikto_network_boundary.py`
- `backend/app/recommendation_capabilities.py`
- `backend/app/recommendation_planner.py`
- `backend/app/recommended_normalization.py`
- `backend/app/recommended_profiles.py`
- `backend/app/recommended_test_authorization.py`
- `backend/app/recommended_testing_reads.py`
- `backend/app/testing_completion_service.py`
- `backend/app/tool_adapter_registry.py`
- `backend/app/zap_adapter.py`
- `backend/app/zap_network_boundary.py`
- `backend/app/zap_normalizer.py`
- `backend/app/zap_profile.py`
- `backend/app/zap_runtime.py`
- `backend/tests/recommendation_fixtures.py`
- `backend/tests/test_automatic_service_start.py`
- `backend/tests/test_dns_recommendation.py`
- `backend/tests/test_expanded_tcp_discovery.py`
- `backend/tests/test_intelligent_planner.py`
- `backend/tests/test_nikto_workflow.py`
- `backend/tests/test_recommendation_planner.py`
- `backend/tests/test_testing_completion_contract.py`
- `backend/tests/test_zap_integration.py`
- `backend/tests/test_zap_kali_acceptance.py`
- `docs/zap-passive-integration.md`
- `src/components/ExecutionDetailsDrawer.test.tsx`
- `src/components/ExecutionDetailsDrawer.tsx`
- `src/components/TestingPage.zap.test.tsx`
- `src/services/testing.ts`
- `src/services/testing.zap.test.ts`
- `docs/zap-passive-validation.md`

## Kali Java startup compatibility correction

Kali Java 25 acceptance reported `Operation not permitted` in
`sun.nio.ch.UnixDispatcher.init`, followed by failure to load ZAP's network
add-on and a separate native-memory allocation failure. OpenJDK's implementation
uses `socketpair(PF_UNIX, SOCK_STREAM, 0)` for its NIO pre-close descriptor:
https://github.com/openjdk/jdk/blob/jdk-25-ga/src/java.base/unix/native/libnio/ch/UnixDispatcher.c
The previous inherited blanket socketpair denial is incompatible with this
initialization. A real local Java 21 regression reproduces that denial and
verifies initialization with the corrected filter; Java 25/ZAP acceptance must
still run on Kali.

The ZAP subclass now permits only anonymous AF_UNIX/SOCK_STREAM/protocol-zero
pairs (including CLOEXEC/NONBLOCK). Creating Unix sockets remains denied, so
this does not enable connections to filesystem or abstract host IPC listeners.
Other pair domains/types/protocols remain denied. Nikto and DNS retain blanket
socketpair denial. Namespace entry, capability dropping, read-only root,
private tmpfs, default-deny endpoint firewall, seccomp escape restrictions,
process groups and cleanup remain unchanged.

The native-memory failure is confirmed, but its precise cause is not established
by the supplied log. JVM default reservations are a plausible contributor to the
existing 3 GiB RLIMIT_AS. The candidate retains that hard limit and the 512 MiB
heap, and explicitly bounds metaspace (192 MiB), class space (64 MiB), code cache
(64 MiB), direct buffers (64 MiB), thread stack (512 KiB), using Serial GC.
These bounds are not a guarantee against resource exhaustion on Kali; they
must pass actual ZAP startup and local HTTP acceptance. No host RAM/swap,
systemd, database or policy activation is changed.

Both JVM streams now go into the private size-limited RAM log. Failure analysis
reads at most 64 KiB and emits only fixed stage/reason/exit and allowlisted
`failure_flags`; keys, arguments and log text never reach normal diagnostics.
Multiple failures can therefore be reported without hiding a permission error
behind a memory label.

After importing the correction, run (no operational database or target access):

```bash
cd ~/ANTIC_Project/UPTIP/frontend
setpriv --inh-caps=-all --ambient-caps=-all --no-new-privs \
  env PYTHONPATH=backend UPTIP_ZAP_CONTAINMENT_TEST=1 \
  .venv/bin/python -m pytest -q -ra -s --tb=short \
  backend/tests/test_zap_runtime_compatibility.py \
  backend/tests/test_zap_kali_acceptance.py \
  -k 'not passive_local_http'
```

Expected: real filter tests, Java NIO initialization, private-workspace/escape
checks, disconnected ZAP version/startup/shutdown. If any fail, retain execution
disabled and share the sanitized diagnostic. The two local HTTP/no-redirect
cases remain a separate explicit local-fixture opt-in documented above. No
worker restart is required for these standalone acceptance tests. The immutable
ZAP v1 policy remains disabled; passing tests alone does not activate execution.

Correction verification in Codex (Python 3.12, Java 21; no ZAP installation):

```bash
PYTHONPATH=backend python -m pytest -q -ra \
  backend/tests/test_zap_runtime_compatibility.py \
  backend/tests/test_zap_integration.py \
  backend/tests/test_zap_kali_acceptance.py \
  backend/tests/test_nikto_network_boundary.py \
  backend/tests/test_nikto_adapter.py \
  backend/tests/test_nmap_adapter_v2.py \
  backend/tests/test_recommended_test_consumer.py \
  backend/tests/test_recommended_test_results.py \
  backend/tests/test_nmap_profiles.py \
  backend/tests/test_nmap_dispatch_authorization.py \
  backend/tests/test_nmap_plan_revalidation.py \
  backend/tests/test_nmap_execution_binding.py
```

Result: 134 passed, 16 skipped, one Starlette/httpx deprecation warning.
Skips: three disposable-PostgreSQL tests, four explicit Kali ZAP acceptance
cases, nine explicit Kali Nikto containment cases. Real Java NIO and child
seccomp tests passed. Python compilation and Git whitespace checks passed.
Frontend tests/build were not rerun: this correction changes no frontend files.
Full Kali Java 25/ZAP acceptance and local HTTP fixtures remain outstanding;
this bundle is a compatibility candidate, not production activation approval.
