# DNS follow-up capability

## Scope

This increment implements **DNS Service Identification** using the existing Nmap
installation, recommendation review, recommended-test queue, worker, endpoint
containment and persistence. It is not a complete DNS security assessment.

The planner requires a trusted, nonpartial `service_discovery` observation with
an open TCP 53 service explicitly identified as `domain`, bound to one canonical
IPv4 target. An open port, host reachability or a version string alone is not a
vulnerability. Other protocols and ports do not inherit this capability.

The fixed profile `nmap-dns-identification` v1 runs only `dns-nsid` using TCP
connect, no reverse DNS, one port, bounded retries/rate, a 15-second script limit,
a 60-second host limit, and a supervisor limit no greater than 180 seconds/5 MiB.
No free-form script names, script arguments, DNS names, zone transfers, recursive
external-domain probes or arbitrary options are exposed.

Official implementation references:

- https://nmap.org/nsedoc/scripts/dns-nsid.html
- https://svn.nmap.org/nmap/scripts/dns-nsid.nse

The script passes the selected port protocol to its DNS queries, requests
`id.server`, `version.bind` and NSID metadata, and sets `norecurse`/`noauth`.
The endpoint boundary independently denies UDP, IPv6 and other destinations.
Its DNS-specific variant permits only the selected IPv4 address on TCP 53;
the existing Nikto boundary continues rejecting port 53. Disconnected version
probes retain no allowed endpoint in either variant.
Absence of metadata does not establish that a server is safe.

## Normal analyst workflow

1. Host/service discovery records genuine DNS evidence.
2. Recommendations shows DNS Service Identification, its Nmap source execution,
   explanation, and persisted review state.
3. The creator explicitly accepts the recommendation.
4. Start Test retrieves server-derived readiness/configuration and confirms its
   snapshot digest. The GET never queues work or authorizes dispatch.
5. The existing recommended-test queue records an immutable endpoint/authorization
   snapshot. Duplicate POSTs replay the same job; they do not renew consent.
6. The existing worker rechecks current actor, assessment lifecycle, accepted
   review, source observation, scope, port boundary, tool state and consent expiry.
7. Nmap runs inside the existing rootless namespace/firewall/seccomp boundary.
   Parent PostgreSQL connectivity remains outside the child namespace.
8. Original XML and stderr are retained with integrity metadata. Only complete,
   verified output can produce structured `dns_service_metadata` observations.

Versioned profile identity and digest are independent of scheduling consent.
Registration alone never authorizes execution. Existing Nikto activation and
disabled historical profiles are unchanged. Nmap baseline adapters remain
unchanged: DNS execution is resolved to its separate contained adapter.

## Results and safety

Only structured XML values from the `dns-nsid` script at the exact TCP endpoint
are normalized. Duplicate/ambiguous fields, extra targets/ports/scripts, malformed
XML, DTD/entities, failed/partial output and invalid NSID encodings fail closed.
Text output remains available as original evidence but is not parsed into claims.
Normalization is idempotent by job, processor version and output digest.

`id.server`, `bind.version` and NSID are server-reported metadata, not verified
product attribution, vulnerabilities, severity or CVE matches. Findings are not
fabricated from these records. If the server refuses metadata or the script does
not produce a verifiable result, processing remains failed/unavailable and the
existing Testing Completion processing gates apply.

Existing original-evidence authorization, assessment isolation, bounded retrieval
and digest verification are reused. The drawer renders values as escaped text;
opening output remains lazy. Empty recommendations distinguish no supported
follow-up from insufficient service evidence using the backend reason.

## Deployment and schema

No new executable, worker service, administrator approval workflow, configuration
secret or migration is introduced. Reuse the operator-pinned Nmap executable and
trusted enabled `tcp-service-discovery` capability. The existing containment
helpers must be available. `/usr/share/nmap` must provide the standard root-owned
Nmap data, libraries and `scripts/dns-nsid.nse`; user-writable paths are rejected.

The existing recommended-job and normalized-observation schema supports Nmap DNS
jobs. No historical receipt or migration is rewritten. Refresh the existing
backend/worker only through the normal deployment procedure after checking for
active/uncertain work; do not automatically replay Blocked or Running jobs.

## Verification

Use fixtures and a marked disposable PostgreSQL database, never operational
`uptip`, to run:

```bash
PYTHONPATH=backend python -m pytest -q -ra \
  backend/tests/test_dns_recommendation.py \
  backend/tests/test_nikto_workflow.py \
  backend/tests/test_expanded_service_start.py

npm test -- \
  src/services/testing.dns.test.ts \
  src/components/ExecutionDetailsDrawer.test.tsx \
  src/components/StartRecommendedTest.test.tsx \
  src/components/TestingPage.test.tsx
```

The existing migration/privilege tests additionally require their restricted
disposable-database administration fixture. Missing database configuration is a
blocked check, not a passing result.

Actual Nmap execution inside this boundary must still be accepted on Kali with
an explicitly authorized isolated DNS endpoint. Automated tests here use fake
scanners; successful Nikto containment tests alone do not prove Nmap syscall
compatibility. No actual DNS scan was executed during this implementation.

UDP, other NSE checks, OS detection, IPv6 and multi-host expansion remain separate
increments. This DNS metadata capability does not claim to implement them.
