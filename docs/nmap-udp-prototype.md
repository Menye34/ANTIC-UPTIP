# Disconnected UDP executor feasibility prototype

## Status and boundaries

This is a diagnostic prototype, **not UDP discovery integration**. There is no
registered adapter, API, scheduling policy, recommendation, worker hook, migration
or production dispatch path. `EXECUTION_ENABLED` is false. No Nmap command is run.
Existing TCP, DNS metadata and Nikto profiles are unchanged.

Nmap's `-sU` scan requires raw-packet privileges on Linux. The current parent
worker is intentionally capability-free, and the TCP namespace drops every child
capability and blocks datagram/raw/packet sockets. Appending `-sU` cannot work.

References:

- https://nmap.org/book/man-port-scanning-techniques.html
- https://nmap.org/book/scan-methods-udp-scan.html

## What this probe tests

The existing trusted namespace holder creates a rootless user/network/mount
namespace, installs its default-deny firewall and remounts filesystems read-only.
The new probe refuses every endpoint, creates no slirp process and has no
external connectivity. The parent never enters the namespace or gains privileges.

Only the diagnostic child retains CAP_NET_RAW (13) in the child-owned user
namespace. All other bounding, effective, permitted, inherited and ambient
capabilities are removed. UID-0 fixups are disabled, and no_new_privs is set.
Seccomp permits AF_INET UDP/ICMP socket protocols while denying packet sockets,
IPv6, UNIX sockets, TCP streams and raw TCP. Namespace escape, mount operations,
ptrace/process-memory access, capability changes and io_uring are denied.

The fixed child program opens and closes sockets. It sends no packets, opens no
database connection and invokes no scanner. It verifies its capability masks,
read-only filesystem and denied escape syscall. The parent verifies its own
capabilities and unchanged namespace identities after supervised child exit and
namespace cleanup. A failed guarantee raises an error; it never enables dispatch.

## Deliberately unresolved requirements

Passing this probe does not prove Nmap UDP compatibility or exact endpoint
containment. In particular, Nmap/libpcap may require AF_PACKET for capture;
packet sockets can inject layer-2 traffic and must not be enabled based solely
on an nftables output chain. This prototype denies them. Do not weaken that
restriction to make Nmap run. A separately demonstrated egress boundary that
raw/packet traffic cannot bypass is required before any real UDP invocation.

Still required before implementation/activation:

1. Demonstrate actual Nmap UDP capture and send behavior with an isolated local
   fixture, and prove IP/port enforcement for every permitted packet path.
2. Verify forbidden destination/port, IPv6, raw/packet injection, fragmentation,
   helper failure, timeout, cancellation, cleanup and parent connectivity cases.
3. Define a versioned fixed UDP profile and explicitly authorized UDP ports;
   TCP consent must never be reused as UDP consent.
4. Integrate the established authorization, scope revalidation, queue, evidence
   and processing architecture only after containment is demonstrated.
5. Preserve `open|filtered` as uncertain. No response is not proof of an open
   service; port-name guesses are not service-identification evidence.
6. Obtain approval for the reviewed executable profile and live local acceptance.

Do not change the worker service, add host executable capabilities, use sudo for
the worker, activate UDP or run a real scan as part of this diagnostic stage.

## Offline tests

```bash
PYTHONPATH=backend python -m pytest -q -ra backend/tests/test_udp_prototype.py
```

## Opt-in Kali acceptance: no target and no packets

Run as the normal non-root user. `setpriv` clears inherited/ambient capabilities
only for this diagnostic process, retaining the production parent requirement.

```bash
cd ~/ANTIC_Project/UPTIP/frontend
setpriv --inh-caps=-all --ambient-caps=-all --no-new-privs \
  env UPTIP_UDP_PROTOTYPE_TEST=1 PYTHONPATH=backend \
  .venv/bin/python -m pytest -q -ra backend/tests/test_udp_prototype.py \
  -k kali_disconnected_udp_raw_socket_probe
```

Missing kernel permissions or tools are a blocked/failed acceptance check, not
permission to disable safeguards. Retaining a namespace-local capability across
exec must be verified on Kali. No kernel acceptance is claimed by offline tests.

### Kali initialization correction

The first Kali probe failed in `preexec_fn` before the diagnostic program ran.
Offline native-library reproduction found a deterministic defect: one socket
rule compared protocol argument 2 twice in the same rule. libseccomp rejected
that construction with `-EINVAL` (-22). The replacement denies protocol 0,
2–16 and values above 17 using separate rules, preserving the exact allowed
protocols ICMP (1) and UDP (17). Packet sockets remain forbidden. A native-library
regression now compiles the real filter without loading it or changing any
process privileges. Further Kali acceptance is still required; this correction
does not prove that every remaining child setup step succeeds.

The next Kali diagnostic established a read-only mount (`ST_RDONLY`) but an
`EACCES` open failure for `/etc/hostname`, which is owned by unmapped host root.
The original assertion therefore confused DAC permissions with mount enforcement.
The corrected probe uses a private parent-owned temporary file, verifies its
writability before namespace entry, and requires **both** ST_RDONLY and EROFS in
the child. It never writes or truncates that file in the child, verifies its
contents afterward, and removes the temporary directory. EACCES is not accepted
as a substitute for mount protection. Diagnostic results include fixed mount and
errno fields without exposing the temporary path.
