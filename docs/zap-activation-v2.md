# ZAP passive execution v2 — operator activation candidate

## Status and preserved history

This release prepares versioned activation support; importing it does not activate
ZAP, configure/restart a worker, register tool availability in PostgreSQL, or run a
scan. ZAP v1 remains disabled with digest
`26fa2755b673f7b55cbd2871772fecd34e5e5e9c7a6ada7b493514ff252b0f9f`.
Every historical v1 plan stays valid for evidence readback/normalization but can
never dispatch. Queued v1 jobs remain untouched; no job is upgraded in place.
Previously Blocked jobs are not retried automatically.

The prior readiness correction passed three consecutive disconnected startups and
two local HTTP/no-crawling/no-redirect cases on Kali, as reported by the operator.
The prior candidate passed 53 backend tests on PostgreSQL 18.4 using the marked
disposable database at 0036, 17 frontend tests and a production build. These are
acceptance evidence for the previous commit, not a claim that v2's new PostgreSQL
cases have run. New v2 integration tests must pass on Kali before activation.

## Exact operator selection

The new release policy keeps the same bounded passive objective and adds version
2 with execution enabled. Default selection remains disabled v1. Selecting v2
requires BOTH trusted configuration values:

- `UPTIP_ZAP_POLICY_VERSION`: `2`
- `UPTIP_ZAP_POLICY_DIGEST`: the exact `authority(2)['digest']` printed below.

Do not set these during candidate verification. This read-only command prints
release metadata without a database connection, scanner launch or activation:

```bash
cd ~/ANTIC_Project/UPTIP/frontend
PYTHONPATH=backend .venv/bin/python - <<'PY'
import json
from app.zap_profile import authority, activation
print(json.dumps({
    'v1': authority(1),
    'v2': authority(2),
    'currently_selected': activation()['policy'],
}, indent=2))
PY
```

Selection uses the existing Nikto trusted settings mechanism: explicit environment
variables and `.env` in the process working directory. It does not require the web
application database configuration inside the worker. API and worker must receive
the same exact release selection; the API working directory and worker backend
working directory may differ. Never assume their `.env` files are the same.
Missing/partial/mismatched/unknown settings fail closed. No analyst input, API
request, recommendation acceptance, or tool installation can select the policy.

The unchanged planner capability definition remains version 1. That is the
planning objective version, not the execution policy version. Recommendation
identities, source evidence, context digests, reviews and deduplication remain
stable across activation. Historical v1 receipts and new v2 receipts are both
readable in the frontend, with only these supported profile versions accepted.
The separate web-application/active ZAP objective remains unavailable.

## Required authorization and runtime

V2 is restricted to the existing canonical IPv4 HTTP/HTTPS root endpoint plan,
with the existing target, port, lifecycle, creator, current user, Accepted review,
CSRF/Origin, fresh snapshot, one-hour consent, scope/tool revisions and independent
worker/runtime revalidation. Activation never constitutes target authorization.
An old v1 readiness snapshot cannot enqueue a v2 job; it must be reviewed again.

The existing recommendation review and Start Test dialog are reused. No write or
scan occurs on recommendation display, review/readiness GET, or opening the dialog.
The explicit Start Test action schedules once and reads authoritative receipts.
Queued does not mean Running. Exact consent and policy are rechecked before and
during launch. Revocation blocks queued v2 work; later reactivation does not retry
Blocked work. Incompatible historical requests are not silently rescheduled.

Existing constraints remain: a single root GET, no redirects/crawling/active scan,
no analyst scripts/add-ons/authenticated sessions, exact endpoint firewall, private
namespace-only API, no DNS/IPv6/host IPC socket connections, capability-free child,
no-new-privileges, namespace/process-group escape guards, private 256 MiB tmpfs,
read-only root, executable/installation pins, bounded memory/output/time and
verified teardown. Anonymous Unix stream pairs are the previously accepted Java
NIO exception; no additional network permission is added.

Original JSON and the exact receipt/plan digest remain bound to assessment,
target, execution and processing history. V2 normalization uses its own parameter
digest, preserves idempotence, and cannot accept a v1 receipt for a v2 plan.
Passive alerts remain scanner claims requiring analyst validation, not verified
vulnerabilities or automatic consolidated Findings.

## Candidate verification before configuring anything

Run the new tests against `uptip_test_readiness_fix` using the previously supplied
marker-checked PostgreSQL wrapper. Keep operational `uptip` out of all test URLs.
Use these test files in that wrapper's pytest argument list:

```text
backend/tests/test_zap_activation.py
backend/tests/test_zap_integration.py
backend/tests/test_zap_readiness.py
backend/tests/test_zap_runtime_compatibility.py
```

These tests simulate the configuration inside the test process and roll back
fixture changes. Scanner execution is mocked. The v2 persistence tests use the
real release-selection mechanism, not a monkeypatched dispatch gate. Cases cover
stale readiness, CSRF denial, stable reviews/identities, read-only reviews, queue
receipt deduplication, v2 normalization/readback, revocation and no Blocked retry.

Frontend validation:

```bash
npm test -- src/services/testing.zap.test.ts src/services/testing.dns.test.ts \
  src/components/StartRecommendedTest.test.tsx src/components/TestingPage.zap.test.tsx \
  src/components/TestingPage.test.tsx src/components/ExecutionDetailsDrawer.test.tsx
npm run build
```

No schema change, migration, privilege grant or data rewrite is required for ZAP
activation support. Local audit migrations 0035/0036 remain separate and are not
included in the bundle. Do not apply unrelated migrations to operational databases
as part of this feature.

## Separate deployment step after acceptance

Do not change systemd or restart the worker as part of importing/testing this
candidate. After operator approval of v2 and successful candidate verification:

1. Inspect the complete current API/worker configuration and active work first.
2. Retain existing Nmap, UDP, DNS, Nikto, evidence directory and dedicated worker
   database settings, service identity and sandbox restrictions.
3. Configure the three existing ZAP pins together (`--zap-java`,
   `--zap-java-sha256`, `--zap-installation-sha256`). Compute/review them from the
   installed trusted Java and ZAP data; never reuse guessed hashes. Package/add-on
   updates invalidate pins and need a separate idle deployment review.
4. With v1 still selected, verify the configured worker's disconnected runtime
   probe and its sanitized `uptip_zap_runtime_verified` event. A failed ZAP probe
   leaves its runner unavailable without replacing/disabling Nmap.
5. Select the exact v2 version/digest in both API and worker trusted configuration,
   then reload/restart those processes only when idle and separately authorized.
   The worker event must show policy version 2 and its exact digest. Tool-state
   capability `http-response-passive-assessment` must also be enabled through the
   existing reviewed tool administration mechanism; no database update is supplied.
6. Use a new, explicitly authorized local assessment with verified complete HTTP
   evidence. Review/accept the passive recommendation, review fresh readiness and
   confirm Start Test once. Check persisted queue/events, final execution result,
   original evidence, normalized observations and unchanged authorization/scope.

No automatic activation or live end-to-end worker scan was performed in Codex.
TLS-target acceptance and final browser/worker acceptance remain environment-specific
checks. API availability alone cannot prove the worker is healthy or pinned: verify
both before any real authorized execution.

## Codex verification of this candidate

Backend command:

```bash
PYTHONPATH=backend python -m pytest -q -ra \
  backend/tests/test_zap_activation.py backend/tests/test_zap_readiness.py \
  backend/tests/test_zap_integration.py backend/tests/test_zap_runtime_compatibility.py \
  backend/tests/test_nikto_activation.py backend/tests/test_nikto_adapter.py \
  backend/tests/test_recommended_test_consumer.py backend/tests/test_recommended_test_results.py \
  backend/tests/test_nmap_profiles.py backend/tests/test_nmap_adapter_v2.py \
  backend/tests/test_nmap_dispatch_authorization.py backend/tests/test_nmap_plan_revalidation.py \
  backend/tests/test_nmap_execution_binding.py backend/tests/test_zap_kali_acceptance.py \
  backend/tests/test_nikto_network_boundary.py
```

Result: 192 passed, 19 skipped, one Starlette/httpx deprecation warning.
Skips: five PostgreSQL/API cases (including the real v2 configuration/persistence
and revocation cases), five explicit Kali ZAP cases, nine Nikto containment cases.
29 activation tests passed, including exact selection, preserved v1 digest,
mutated policies/plans, revoked/Blocked jobs, and isolated optional worker startup.
No operational PostgreSQL or real target scans were accessed.

Frontend command (also includes `src/services/testing.reads.test.ts` in the six-file
command above): 126 passed, seven files. TypeScript/production Vite build and
changed-file ESLint passed. An initial test-fixture TypeScript literal-type error
was corrected by annotating the fixture with the API data type; no production
validation was weakened. npm emitted an environment `http-proxy` deprecation
warning. Verification used the clean baseline plus these frontend changes,
excluding the user's pending dashboard/report modifications and their extra
PDF/DOCX dependencies. Re-run tests/build against the combined Kali working tree.
Python compilation, Git whitespace checks and pending-source byte comparisons
passed. No previous migrations were edited; repository migration head remains
0034. All 40 supplied pending user source files remain byte-for-byte unchanged.
Their uncommitted modifications/additions are excluded from this commit/bundle. The local working tree therefore remains dirty with
that unrelated work; this is not represented as a clean full-project checkout.
