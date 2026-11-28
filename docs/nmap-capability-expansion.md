# Nmap capability expansion

## Implemented foundation

`nmap_profiles.py` is the release-owned registry shared by adapter plan validation
and result processing. It registers the existing profiles and expanded service v2:

| Profile | Version | Processor | Processor version | Observation |
| --- | --- | --- | --- | --- |
| network-discovery | 2 | nmap-host-discovery | 2 | host_discovery |
| service-discovery | 1 | nmap-service-discovery | 1 | service_discovery |
| service-discovery | 2 | nmap-service-discovery | 2 | service_discovery |

Historical definitions, parameter digests, processor identities, and scheduling
policies 1–3 are unchanged. A new scheduling policy 4 applies only to new Start
confirmations. Registration is not dispatch authorization. Current
assessment, consent, target, tool, runtime and worker ownership checks still apply.

Previously, any attempt whose profile was not `service-discovery` selected the
host parser. Unknown identities and versions now fail before persistence rather
than being implicitly interpreted as host discovery. Known profiles must also
have their exact validated plan before their parser runs. Successful historical
processing outcomes retain the existing idempotency lookup.

No migration is required. Network Discovery v1 remains preparation-only and is not newly registered
for execution or processing.

## Expanded TCP service detection

`nmap_tcp_service_profile.py` defines `service-discovery` version 2. An explicit
request can select up to 1,024 unique TCP ports anywhere in 1–65,535 on exactly
one canonical, currently authorized IPv4 target. This is a resource limit, not a
list of assumed HTTP ports. The profile retains TCP connect, light service
detection and bounded rate, retries, parallelism, time and output. No arbitrary
flags, custom NSE selection, OS detection, UDP, root or capabilities are enabled.

The existing endpoint accepts an optional `profile_version` (default 1):

```text
POST /api/v1/assessments/{assessment_id}/testing/service-discovery
{ "target_id": "<authorized target UUID>", "profile_version": 2,
  "ports": [22, 80, 443, 5432, 8080], "confirmed": true }
```

The existing authenticated session, Origin, CSRF and idempotency headers remain
required. This example is an API contract, not authorization to scan a target.
There is no new page or scheduling card. Normal analyst operation selects v2
through the existing Start review and confirmation; the explicit endpoint remains
available for eligible targets without a service request. No manual API call is
required for a newly started assessment with the verified service capability.

The creator must explicitly confirm the exact list. A configured nonempty scope
port restriction is an upper boundary, not overridden by consent. With no such
restriction, the exact list in the new consent establishes the port boundary;
address membership alone does not launch scanning. Both activities may be queued
atomically, but host discovery must be Completed before v2 service dispatch.
Current actor permissions, lifecycle, scope, baseline, tool and
consent expiry/revocation are revalidated through the existing worker path,
including prelaunch, periodic and final checks. Registration alone grants no
execution permission. Requests with prior attempts or Blocked status are not
automatically retried.

Profile identity/version is included in the receipt. Idempotency conflicts include
profile version. The frontend rejects unversioned or mismatched v2 receipts and
retains existing uncertain-outcome behavior without retrying a POST.

New Start scheduling uses policy v4 and TCP service profile v2. Its fixed default
is TCP ports 1–1000 plus 3000, 5000, 8000, 8080, 8443 and 8888 (1,006 ports).
These are explicit numeric ports, not a claim to be Nmap's frequency-ranked top
ports. A nonempty exact-address scope port boundary replaces the default in full;
it is never enlarged or intersected with the historical web-only baseline.
The existing Start dialog shows the actual profile version, target and exact port
coverage as ranges, and explains that active service detection is being queued.
The worker still requires its independent dispatch checks. No scan happens in
readiness GET or confirmation POST. Larger plans may hit the existing timeout;
partial results are not promoted to verified observations.

Historical policy v3 retains its eight-port v1 plan, and policies 1/2 keep their
original definitions too. No old consent, queue entry or receipt is upgraded. The original v1
module and its digest are untouched. A target already having service discovery
under the same Start authorization cannot receive a duplicate request, including
a v1-to-v2 replacement. Testing APIs use the existing request, attempt, evidence,
processing and observation records; there is no second queue.

The existing schema supports the new plans and processor version in JSON/version
fields. Explicit scope entries retain their 16-port constraint. Expanding that
separate scope-entry contract would require an additive migration and matching
UI/API changes; no historical migration has been edited here.

## Following implementation increments

Further profiles must register explicit result processors. Port observations must
not imply detected services, application identity, or vulnerabilities. Existing
service normalization retains non-web services; the current recommendation rules
only use validated HTTP/HTTPS services and verified web applications. New rules
and tool integrations are separate work from profile registration.

UDP, selected NSE checks, OS detection, IPv6 and multiple-host scanning remain
unimplemented. Each requires compatible scope, runtime, parser and recommendation
handling. The current capability-free, non-root worker is preserved.

## Offline regression command

```bash
PYTHONPATH=backend python -m pytest -q \
  backend/tests/test_nmap_profiles.py \
  backend/tests/test_expanded_tcp_discovery.py \
  backend/tests/test_expanded_service_start.py \
  backend/tests/test_nmap_adapter_v2.py \
  backend/tests/test_nmap_execution_binding.py \
  backend/tests/test_nmap_dispatch_authorization.py \
  backend/tests/test_nmap_plan_revalidation.py
```

Database tests require explicitly configured disposable PostgreSQL and must not
use the operational `uptip` database. No real scanner invocation is needed for
the registry tests.

## Kali acceptance (not yet verified here)

Use the existing disposable PostgreSQL setup and test identities, never the live
`uptip` database, for the database-backed tests above plus
`test_automatic_service_start.py`, `test_scoped_service_start.py`, and
`test_service_dispatch_diagnostics.py`. These tests use fake adapters.

After reviewing and installing the code, restart the existing backend and worker
through the deployment's normal procedure so all processes load policy v4 and
profile v2. Do not start another worker or retry historical Blocked executions.
In the browser, create a new assessment for an explicitly authorized isolated
test target, review the displayed port coverage and active-testing notice, then
explicitly confirm Start only if that coverage is authorized. Verify two durable
Queued requests in T-01. Service dispatch must wait for successful host discovery.
Check evidence and processing before accepting any recommendation. This manual
scan acceptance requires separate local authorization; no real scan was run here.

Figma T-01 (`357:25`) was retrieved as a design context and screenshot. It has no
service-scheduling card. The implementation preserves its existing tabs, metrics,
execution table and context cards; only the existing Start confirmation's
description of actual planned coverage is extended. Actual-browser visual
acceptance is still outstanding.
