# UDP discovery integration — acceptance candidate

## Status and scope

The isolated gateway acceptance at `7bdaa2f` passed on Kali. That acceptance
contained its own target namespace and did **not** prove a relay to a real
endpoint. This change implements a separate live relay and the application path;
its PostgreSQL migration/integration and Kali live relay acceptance remain
mandatory before operational activation. No operational database, worker service,
capability configuration or execution policy is activated by importing this code.

This initial profile discovers UDP port states on **53, 123, 161** only. It does
not implement every Nmap feature, UDP service version detection, NSE scripts,
recursion testing, SNMP credential testing or vulnerability detection.

## Authorization and lifecycle

- Existing host and TCP profiles and their historical policy digests are retained.
- Existing assessments are not backfilled with UDP requests.
- A new Start review includes UDP only when the trusted Nmap tool state separately
  includes `udp-discovery`. Without it the existing two-activity workflow stays
  intact. Do not add this capability before accepting the relay.
- The existing confirmation lists the actual target and UDP ports. Confirmation,
  authenticated creator authorization and existing Origin/CSRF checks are required.
- A distinct immutable receipt (`source=udp_assessment_start`,
  `purpose=explicit_udp_discovery`, `udp_consent_digest`) binds the exact reviewed
  plan, actor, host authorization, target, scope/tool/evaluation revisions and
  expiry. The existing generic consent storage and revocation table are reused;
  TCP receipts do not authorize UDP. The table's existing name is historical.
- `scope_entries.tcp_ports` constrains TCP only. It does not grant UDP permission.
  The current target scope and the separately reviewed fixed UDP plan jointly
  define UDP permission. No editable/general UDP port field is introduced.
- Host discovery must finish successfully first. Pending host work is deferred,
  not permanently blocked. Failed host work, changed/revoked/expired consent,
  scope or tool changes, invalid attempts, cancellation and unknown process state
  remain fail-closed under the shared locks and heartbeat checks.
- UDP uses the existing baseline request queue, attempts, execution events,
  evidence files, processing outcomes and completion safety calculations. There
  is no extra worker, daemon, queue or automatic retry of Blocked requests.
- The same worker requires separate `--enable-udp` operator opt-in. Without it UDP
  requests are left Queued and never passed to the TCP adapter. Queued work blocks
  completion. Configuration must therefore be deployed before enabling the tool
  capability; do not enable capability just to clear a UI state.

## Boundary and limits

The parent remains non-root, capability-free, in its original network namespace,
with its database connectivity intact. Trusted root-owned helper binaries create
new user, network and read-only mount namespaces. The scanner receives NET_RAW
only inside the new user namespace, plus no-new-privileges and seccomp. AF_PACKET
and IPPROTO_RAW are necessary for the pinned standard Nmap binary; their actual
packets are inspected by an **independent gateway**, not by socket protocol labels.

Scanner veth traffic crosses a default-deny netdev ingress chain before IP
reassembly: exact source, target, UDP destination set, no IPv6, IP options or
fragments, maximum 1200-byte IP packet and bounded packet rate. Forwarding repeats
those boundaries. Only established UDP replies and related destination-unreachable
ICMP from the target can return. A private-namespace NAT rule and trusted
slirp4netns relay supply egress. There are no host routes, sysctl or firewall
changes. Scanner DNS, arbitrary TCP and namespace/firewall modification remain
unavailable. Internal relay/transit and loopback destinations are rejected.

Profile limits: 3 ports, one scanner process through shared worker ownership,
5 probes/second, one retry, Nmap host timeout 120s, supervised maximum 180s,
5 MiB combined output and safety interval at most 1s. The gateway independently
caps rate and packet length. Helper setup uses bounded waits; process identities,
pinned namespaces and verified teardown remain mandatory. Uncertain teardown is
not recorded as successful safe termination.

Stage/exit/errno diagnostics use fixed codes and integers. Helper stderr, scanner
output, database URLs and credentials are not included in operator setup logs.

## Evidence and UI

Original XML remains immutable evidence with the existing hash/provenance checks.
The bounded parser verifies successful complete Nmap output, exact scan-info UDP
port list, one matching IPv4 target and accounted-for port states. Malformed,
partial, out-of-scope, scripted or wrong-protocol output is rejected.

Explicit rows produce `udp_port_discovery` facts with only address, integer port,
transport and state. `open|filtered` stays uncertain. Nmap's port-table names and
versions are ignored. Aggregate `extraports` counts do not invent per-port facts.
The drawer shows Port / State with an uncertainty explanation and preserves lazy
original output, focus, disclosures, polling and existing layout. Empty explicit
rows are unavailable individual states, not zero successful service detections.

UDP facts cannot enter existing HTTP/Nikto or TCP DNS recommendation rules. No
new recommendation tool is enabled by this change. TCP evidence continues to
produce its existing recommendations independently.

## Migration 0034

Additive revision `0034` follows `0033`. It creates an insert validation trigger
for UDP observation type, exact target, authorized UDP port, transport and state,
and rejects invented service/version fields or UDP facts on another profile.
Existing immutable/provenance/history triggers and role privileges stay intact.
No existing table data or historical migration is rewritten; no new grant is made.
Downgrade refuses while UDP requests or observations exist. Do not bypass this
refusal. Real upgrade/trigger/downgrade acceptance must use a marked disposable
PostgreSQL database first. This environment cannot validate PostgreSQL DDL.

## Kali validation order

Keep the production tool capability and worker UDP flag off while validating.
No change to systemd or a running worker is necessary for the following tests.

1. Import the candidate while preserving local pending work and verify HEAD.
2. Use the previously verified **marked disposable** test database only; point
   the existing guarded test launcher at it. Upgrade that disposable database to
   `0034` and run the tests below. Never reuse operational `uptip` in a test URL.
3. Re-run isolated gateway acceptance and the new live relay acceptance. The
   latter creates two temporary listeners on **this Kali machine itself**,
   UDP 53999 and 53998. It requires an explicit locally bindable IPv4 address,
   tests the actual Nmap binary, both raw packet paths, blocked wrong-port
   delivery, child containment, parent isolation and cleanup. It cannot be used
   to substitute an external phone/public target. It changes no tool capability,
   consent, operational data, service unit or policy activation.
4. Only after all gates pass, separately review runtime deployment and enablement
   on a new explicitly authorized assessment. Do not retry historical requests.

Commands, from the repository with its virtual environment activated:

```bash
PYTHONPATH=backend python -m pytest -q -ra \
  backend/tests/test_udp_discovery.py \
  backend/tests/test_udp_prototype.py \
  backend/tests/test_udp_gateway_fixture.py \
  backend/tests/test_udp_nmap_fixture.py \
  backend/tests/test_udp_relay_acceptance.py

npm test -- \
  src/components/AssessmentTargets.start.test.tsx \
  src/components/ExecutionDetailsDrawer.test.tsx \
  src/components/TestingPage.test.tsx
npm run build

ip -4 -br address show eth0
```

After explicitly verifying `192.168.161.131` is still **Kali's own address**:

```bash
setpriv --inh-caps=-all --ambient-caps=-all --no-new-privs \
  env PYTHONPATH=backend UPTIP_UDP_RELAY_TEST=1 \
  UPTIP_AUTHORIZED_TEST_IPV4=192.168.161.131 \
  UPTIP_TEST_NMAP_EXECUTABLE=/opt/uptip/bin/nmap \
  UPTIP_TEST_NMAP_SHA256=5b42c994b6f5804be11726deae943defc868dbe91d8362b3a2686b7d5160667f \
  UPTIP_TEST_NMAP_VERSION=7.99 \
  .venv/bin/python -m pytest -q -ra -s --tb=short \
  backend/tests/test_udp_relay_acceptance.py -k kali_udp_live_relay_acceptance
```

An occupied test port must be reported; do not kill unrelated listeners, run as
root, change file capabilities, disable safeguards or replace a failed gate with
a mock result. A fixture pass is required evidence, not permission to scan other
systems. PostgreSQL integration, operational configuration review and browser
acceptance remain separate gates.
