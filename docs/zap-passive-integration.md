# ZAP passive HTTP-response assessment

Versioned activation support is documented in [zap-activation-v2.md](zap-activation-v2.md).
The original disabled v1 acceptance candidate is described below; v1 remains immutable.

## Implemented scope

Based on `effd3caa7d86ee6894c20c6c516075dcd14cdfc5`, this adds a distinct
**HTTP Response Passive Assessment — OWASP ZAP** objective for trusted, complete,
processed Nmap HTTP/HTTPS service observations. No host-only, unknown, UDP-port or
`open|filtered` fact authorizes or generates this assessment. DNS remains its
existing independent Nmap objective.

The existing application-assessment definition and its `web_application` evidence
contract are retained. The new objective does **not** manufacture that observation
or claim that an open HTTP service proves a web application. It analyzes one root
HTTP response. Nikto's objective, identity, review history and profiles are retained.
Adding the distinct objective increases recommendation totals and pending review
counts; the total badge and shared completion calculations remain authoritative.

An HTTPS observation can now produce Nikto and passive ZAP suggestions with the
same underlying provenance and distinct stable objective identities. Recommendations
are not vulnerabilities and are not execution permission. New suggestions must be
reviewed under the existing completion rules. Deferred decisions remain blockers.

## Execution gate

Release policy `uptip-zap-http-passive` version 1 is **disabled** and immutable.
Nothing in installation discovery, a recommendation, review acceptance, a passing
unit test or a worker pin setting changes that fact. Start POST continues to deny
execution. Do not edit `execution_enabled`, policy digests, old consent records or
existing jobs to activate this candidate. A separately reviewed release policy
will be needed after PostgreSQL, JVM/containment and browser acceptance.

The shared runner still enforces creator-only Start, active analyst identity,
assessment Testing lifecycle, authorized IPv4/TCP endpoint and scope restrictions,
current tool/review revisions, Accepted review, explicit confirmation, immutable
consent, digest checks, expiry and fresh runtime revalidation. GET review and
readiness remain read-only. Existing Origin, session and CSRF checks are unchanged.
Reviewing/opening a card does not launch ZAP or persist a decision automatically.

## Runtime

The existing worker, recommended queue, source locks, single-worker ownership,
safety callbacks, process identity, bounded streams, timeout and cleanup are reused.
No container, additional systemd worker or host-network control service is added.
A short-lived ZAP process and its fixed Python supervisor share one supervised job
process group. The child-only ZAP API binds `127.0.0.1:8097` **inside the new network
namespace**, with a freshly generated secret API key. It is not exposed on Kali's
host interfaces or the frontend. No API key is stored in consent or returned to users.

The fixed workflow checks ZAP version, sends one root GET through core/sendRequest
with **followRedirects=false**, waits for passive processing, generates a traditional
JSON report and shuts ZAP down. There is no spider, active scan, browser, script,
login, brute force, out-of-band check, arbitrary analyst URL or free-form API action.
The installed Automation add-on is not needed to accept free-form plans: the
integration uses a fixed API sequence to make redirect handling explicit.

The existing exact endpoint firewall is extended only for the private loopback
control channel. DNS, IPv6, raw sockets, AF_UNIX socket creation and namespace escape remain denied.
The accepted Java compatibility correction allows only anonymous AF_UNIX stream
socket pairs; those cannot connect to host IPC listeners.
A new read-only-root holder hook leaves existing Nikto/DNS behavior unchanged.
ZAP gets a private, 256-MiB tmpfs mount, nosuid/nodev/noexec, for its home, session,
temporary files, report and bounded Java diagnostics. Its contents never appear
in the host directory and disappear with namespace cleanup. No host mount, firewall,
sysctl, worker database connection or operational filesystem content is changed.

The child remains capability-free with no-new-privileges and the existing seccomp
restrictions. An additional filter prevents setsid/setpgid process-group escape.
Limits include one ZAP JVM, 512-MiB maximum heap, two JVM active processors, 180-second
supervision, 150-second workflow deadline, bounded startup/API polling, 5-MiB combined
stored output, 256 descriptors/process limit, 3-GiB address-space limit, 16-MiB file
limit and disabled core dumps. These limits require real JVM acceptance on Kali;
none are silently relaxed if the JVM or an add-on fails.

Java is pinned by canonical trusted path and SHA-256. The entire root-owned ZAP
installation (including add-ons and library targets) is fingerprinted before and
after each execution. The Python helper uses the same trusted root-owned helper
architecture as existing containment. Package updates require an idle worker and
new operator-reviewed pins. Do not weaken ownership, write permissions, seccomp,
mount flags, namespace restrictions or capability checks to make acceptance pass.

Optional worker arguments are `--zap-java`, `--zap-java-sha256` and
`--zap-installation-sha256`, supplied together. They only configure/probe the runtime;
they do not enable the disabled release. Do not update systemd yet. Nmap, UDP, DNS
and Nikto retain their existing configuration and dispatch paths.

## Evidence and results

The original ZAP JSON is persisted as digest-protected stdout. A small structured
stderr receipt binds the request URL/method, HTTP status, no-follow behavior,
completed passive queue, exact plan parameter digest and original report SHA-256.
Missing/contradictory receipts and partial or unverified process outcomes cannot
be treated as a successful assessment. Failure diagnostics use fixed stage/reason
codes and Java exit status; API keys, raw Java argv and helper log text are not
exposed. Private Java diagnostic text is inspected only for fixed failure categories.

Normalization validates scanner version, endpoint, risk/confidence types, rule IDs,
GET-only root URLs, absence of active payloads, limits and deduplication. A receipt-
backed empty alert report records HTTP response coverage, not proof of security.
`zap_http_response` and `zap_passive_alert` are immutable, assessment-bound recommended
observations in the existing tables. Reprocessing is idempotent. Reported risk and
confidence remain scanner claims requiring analyst validation.

The existing Execution Details drawer shows coverage and escaped alerts, reported
risk/confidence, endpoint, rule and supporting evidence. Original output remains
lazy and integrity checked. No unrelated screen or navigation is redesigned.
Automatic promotion of these new alerts to consolidated Findings, active web
application scanning, crawling and authenticated sessions are **not implemented**.
Those require separately reviewed rules/capabilities; no confirmed findings are
fabricated to fill that gap.

No schema change or migration is required. The queue, processing and observation
schemas and privilege grants are generic. Existing history and migration 0034 are
preserved. No database roles receive new privileges.

## Required Kali acceptance

Import the candidate first. Do not restart/configure the production worker or
activate ZAP. Use capability-free execution as with the earlier containment tests:

```bash
cd ~/ANTIC_Project/UPTIP/frontend
source .venv/bin/activate

setpriv --inh-caps=-all --ambient-caps=-all --no-new-privs \
  env PYTHONPATH=backend UPTIP_ZAP_CONTAINMENT_TEST=1 \
  .venv/bin/python -m pytest -q -ra -s --tb=short \
  backend/tests/test_zap_kali_acceptance.py \
  -k 'private_workspace or disconnected_startup'
```

This first gate contacts no target. It verifies the new private tmpfs/escape guards
and starts, identifies and stops the installed ZAP/JVM in disconnected containment.
Do not change systemd or run the worker as root for this test. A failure must be
diagnosed, not ignored. The installed Java executable and ZAP files are read-only
inputs; no application session/configuration is reused or changed.

After that succeeds, inspect Kali's own IPv4 address. The following additional
opt-in creates a temporary HTTP listener **on that local address only**, verifies
passive analysis, and proves that a same-endpoint redirect and linked page are not
followed. No external phone, public target or operational assessment is contacted:

```bash
ip -4 -br address show eth0
# Only if 192.168.161.131 is still Kali's own address:
setpriv --inh-caps=-all --ambient-caps=-all --no-new-privs \
  env PYTHONPATH=backend UPTIP_ZAP_CONTAINMENT_TEST=1 UPTIP_ZAP_LOCAL_HTTP_TEST=1 \
  UPTIP_AUTHORIZED_TEST_IPV4=192.168.161.131 \
  .venv/bin/python -m pytest -q -ra -s --tb=short \
  backend/tests/test_zap_kali_acceptance.py
```

New SQL/API tests are in `test_zap_integration.py`. Run them through the previously
verified guarded disposable-PostgreSQL launcher. They include actual service-evidence
planning, read-only review, CSRF, creator/scoping checks, Deferred blockers, disabled
Start and simulated-enabled persistence/normalization/readback. The simulated release
gate is explicitly test-only; it does not claim version 1 can be activated. Database
`uptip` must never be selected for these tests. No migration beyond 0034 is needed.

HTTPS runtime acceptance, real PostgreSQL integration, privilege/concurrency
regressions and actual-browser review remain required before any execution release.
Unit tests and HTTP fixtures alone are not evidence that those checks passed.

## Protocol references

- [ZAP API reference](https://www.zaproxy.org/docs/api/) — core/sendRequest,
  followRedirects and passive recordsToScan.
- [Report generation API](https://www.zaproxy.org/docs/desktop/addons/report-generation/api/)
  — traditional-json report generation into the private workspace.
- [Command-line reference](https://www.zaproxy.org/docs/desktop/cmdline/) — private
  home, direct JAR invocation and silent startup.
