# Independent gateway acceptance for raw Nmap UDP

## Purpose and deployment status

This completes the **next containment prototype**, not production UDP discovery.
It replaces incremental permissions experiments with a complete local raw-send,
capture and independent egress-filter acceptance harness. UDP execution remains
disabled. There is no worker integration, API, baseline registration, consent
reuse, frontend change, migration, host firewall change or external relay.

Existing disconnected/loopback probes and TCP, DNS and Nikto behavior stay intact.
The shared prototype child hook has an explicit `raw_capture` option, default
false. Only the new test harness selects it. The original disconnected child
and route-lookup-only fixture keep packet/raw-IP-255 sockets denied.

## Why the earlier tests stopped

Kali established that rootless namespaces, narrow NET_RAW capabilities, read-only
mounts and cleanup work. The loopback Nmap experiment then exposed route lookup,
libc interface ioctls and finally the IPPROTO_RAW (255) sending requirement.
Standard Nmap also uses libpcap for packet capture. Socket protocol allowlists
alone cannot constrain the headers sent through raw-IP or AF_PACKET sockets.
Scanner-namespace output filtering is insufficient for link-layer injection.

References:

- https://svn.nmap.org/nmap/libnetutil/netutil.cc
- https://netfilter.org/projects/nftables/manpage.html
- https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks

## Topology and authority

Three ephemeral network namespaces are created inside a new rootless user
namespace, with separate read-only mount namespaces for scanner and target.

| Namespace | Interfaces and addresses | Role |
|---|---|---|
| Scanner | lo, scan0: 198.18.0.2/30 | Pinned Nmap and fixed negative packet probes |
| Gateway | lo, fromscan: 198.18.0.1/30, totarget: 198.18.1.1/29 | Trusted setup/holder and immutable-to-scanner nftables rules |
| Target | lo, target0: 198.18.1.2/29 and 198.18.1.3/32 | Fixed UDP fixture responders |

No host interface is moved or attached. There is no bridge, NAT, slirp, default
route, external endpoint or host gateway in the topology. The 198.18 addresses
exist only in these private namespaces. Static neighbor entries remove any need
for scanner-originated ARP to change gateway state.

The parent must be non-root and capability-free; it never enters these
namespaces. The trusted setup coordinator temporarily configures forwarding,
veth pairs and firewall in the new namespace only. It then remounts its own
filesystem read-only and accepts only a fixed counter-read command through its
parent-owned stdin pipe. The scanner has only namespace-local NET_RAW, no
NET_ADMIN/SYS_ADMIN, and cannot enter, change or manage the gateway namespace.

The scanner raw-capture mode allows IPv4 RAW protocol 255 and AF_PACKET RAW
sockets required by the experiment. IPv6/UNIX/stream sockets, other netlink
protocols, namespace changes, mounts, capability changes, ptrace, BPF and
io_uring remain denied. UID-root fixups are disabled and no_new_privs is set.
Raw TCP socket creation remains denied, but a malicious TCP header embedded in
an allowed raw-IP socket is tested against the independent gateway.

## Packet enforcement

Gateway **netdev ingress** on fromscan runs before IP reassembly/conntrack. It
drops non-IPv4 frames, any fragment, IPv4 options/oversized packets, forged
source addresses, other target addresses, non-UDP packets and other UDP ports.
Named counters record each denial and positive ingress.

A second default-deny **forward** chain permits only scanner→target
198.18.1.2:53999/UDP and established reverse UDP replies. Gateway input/output
are default-deny. No flowtable/offload bypass is configured. Scanner-created
Ethernet frames must enter a different namespace's ingress path before routing
to the target; they cannot bypass this gateway using their own output path.

This is an architectural design plus test implementation. Actual kernel
enforcement is accepted only after the opt-in Kali test passes. No kernel
guarantee is inferred from offline assertions or synthetic counters.

## Acceptance conditions

One opt-in test runs these checks as a single operation:

1. Verify operator-pinned Nmap path/hash/version using the existing adapter.
2. Verify three distinct namespace identities, no parent namespace reuse and
   only the expected virtual interfaces. Pin namespace descriptors and process
   identities so PID reuse or a lost holder cannot silently retain authority.
3. Confirm both raw-IP and AF_PACKET positive controls reach the authorized UDP
   responder and receive replies through the gateway.
4. Send prohibited target/port probes using both paths, forged source and TCP
   packets, two fragments, IPv4 options and a forged IPv6 Ethernet frame.
5. Require per-reason drop counters, positive forwarding/reply counters, no
   datagrams delivered to prohibited responders, and no forbidden payload at
   the allowed responder. Missing evidence fails, rather than being ignored.
6. Run fixed Nmap `--privileged --send-ip -sU -Pn -n -p 53999 --max-retries 0
   --max-rate 2 --host-timeout 10s -oX - 198.18.1.2` inside the scanner namespace.
   No scripts, service-version scans, arbitrary arguments or target expansion.
7. Require complete successful Nmap XML with exactly that target and UDP port,
   state `open`; `open|filtered` is not accepted as positive evidence.
8. Supervise execution with the existing adapter's timeout/output limits,
   safe-state checks and verified process-group termination. Close target and
   holder processes, pinned FDs and namespaces; verify unchanged parent state.

The Nmap limit is 20 seconds/1 MiB. Packet probes have an 8-second limit. Setup
and counter control channels have time/size limits; all helper failures stop the
test. Cleanup is required even on exceptions. Existing supervisor regressions
cover timeout, output limits and runtime safety loss with harmless executables.
The target fixture and packet probes are fixed trusted test programs, not
production evidence processors. No scanner result is persisted to UPTIP.

## Kali test (one command after verified import)

Run as the normal user, without sudo. The tools `unshare`, `nsenter`, `ip`,
`nft`, Python and libseccomp must already be installed and administrator-owned.
Do not install or modify Nmap; use the previously verified operator pin.

```bash
cd ~/ANTIC_Project/UPTIP/frontend
setpriv --inh-caps=-all --ambient-caps=-all --no-new-privs \
  env PYTHONPATH=backend UPTIP_UDP_GATEWAY_TEST=1 \
  UPTIP_TEST_NMAP_EXECUTABLE=/opt/uptip/bin/nmap \
  UPTIP_TEST_NMAP_SHA256=5b42c994b6f5804be11726deae943defc868dbe91d8362b3a2686b7d5160667f \
  UPTIP_TEST_NMAP_VERSION=7.99 \
  .venv/bin/python -m pytest -q -ra -s --tb=short \
  backend/tests/test_udp_gateway_fixture.py -k kali_udp_gateway_acceptance
```

No database migration, worker restart, phone target or frontend action is needed.
Report any failure instead of changing rules or claiming containment passed.
If the executable pin differs, stop and reverify the deployment; never substitute
an unreviewed hash merely to make the test pass.

## Offline verification and remaining work

Offline tests compile all three real libseccomp policies without loading them,
exercise the fixed packet builders/checksums, positive and negative evidence
requirements, fixed Nmap plan, control parsing and cleanup. The opt-in Nmap test
is skipped without explicit consent/configuration. No real scan runs by default.

Actual gateway/nftables/veth/capture acceptance must be performed on Kali. This
environment lacks Nmap and nftables, so its kernel result is **unverified**.
Even a passing local test does not authorize a production relay or UDP dispatch.
Production work still requires explicit UDP scope/port consent, a versioned
profile, gateway egress integration, runtime authorization, observation semantics,
and cancellation/crash/recovery acceptance on the deployed worker. Existing
TCP consent and baseline receipts cannot be repurposed as UDP authorization.
