# Isolated Nmap UDP loopback compatibility fixture

This extends the disconnected capability probe. It does not integrate or enable
UDP in the worker, baseline, Recommendations API, scheduling or frontend.

## Exact behavior

The harness is test-only (`backend/tests/udp_nmap_fixture.py`). Explicit opt-in
and an operator-verified Nmap path/hash/version are mandatory. The executable is
verified with the existing trusted pinned-descriptor adapter. No executable file
capability, sudo, daemon or systemd change is introduced.

1. Create a rootless user/network/read-only mount namespace through the existing
   holder. Do not start slirp or attach an external interface.
2. Verify the setup helper entered the pinned child network namespace and that
   it has only `lo`; bring up that namespace's loopback interface. This helper
   has namespace setup privileges only, not host network privileges.
3. Start a temporary UDP responder at **127.0.0.1:53999 in that namespace**.
   The address does not refer to Kali host loopback, the phone or any LAN target.
4. Invoke only the fixed command `--privileged --send-ip -sU -Pn -n -p 53999
   --max-retries 0 --max-rate 2 --host-timeout 10s -oX - 127.0.0.1`.
5. Retain the tested child-local NET_RAW restriction, blocked packet sockets,
   IPv6/UNIX/TCP restrictions, read-only mounts, no_new_privs, and escape checks.
   nftables allows only UDP loopback fixture request/reply traffic, default deny
   elsewhere. No operational database is contacted.
6. Supervise Nmap using the existing bounded-output, timeout, safe-state and
   process-group cleanup implementation (20 seconds/1 MiB maximum). Supervise
   and clean up the listener, then tear down the namespace and check the parent.

The test requires successful, nonpartial, terminated Nmap output containing
exactly the fixed loopback target, UDP port 53999, state **open**, and successful
run completion. `open|filtered` is not accepted as positive discovery. A scanner
failure is a failed compatibility test, never a passing acceptance result.
Bounded fixture-only stderr is included in failures to identify capture or
socket setup problems. It contains no operational target or scanner findings.

Nmap may need socket protocols/families blocked by the prototype. In particular,
`--send-ip` selects the sending path, not a guarantee that capture avoids packet
sockets. Do not relax those guards based on a failed test. The test establishes
compatibility or supplies evidence of a remaining incompatibility.

## Offline tests

```bash
PYTHONPATH=backend python -m pytest -q -ra \
  backend/tests/test_udp_prototype.py backend/tests/test_udp_nmap_fixture.py
```

## Kali opt-in (isolated loopback only)

After importing the test changes, use the previously verified operator pin.
If the pin no longer matches, stop; do not replace it with an unreviewed hash.

```bash
cd ~/ANTIC_Project/UPTIP/frontend
setpriv --inh-caps=-all --ambient-caps=-all --no-new-privs \
  env PYTHONPATH=backend UPTIP_UDP_NMAP_FIXTURE_TEST=1 \
  UPTIP_TEST_NMAP_EXECUTABLE=/opt/uptip/bin/nmap \
  UPTIP_TEST_NMAP_SHA256=5b42c994b6f5804be11726deae943defc868dbe91d8362b3a2686b7d5160667f \
  UPTIP_TEST_NMAP_VERSION=7.99 \
  .venv/bin/python -m pytest -q -ra --tb=short \
  backend/tests/test_udp_nmap_fixture.py -k kali_nmap_udp_loopback_compatibility
```

No worker restart, database migration, frontend action or external target is
needed. This is the only real Nmap invocation in this stage and requires the
explicit environment opt-in above. Offline tests never invoke Nmap.

## Acceptance still outstanding after compatibility

Even a passing loopback test does not prove containment for externally routed
UDP. IP/port boundaries, spoofing/fragmentation, capture/injection paths, timeout,
cancellation, helper failure, and parent connectivity must be demonstrated in
an isolated multi-endpoint fixture before designing production UDP dispatch.
Existing TCP consent cannot authorize UDP. Existing worker and scanner policies
remain unchanged and UDP execution remains disabled.

## Route-lookup compatibility result and test variant

Kali reached Nmap and returned `route_dst_netlink: cannot create AF_NETLINK
socket: Operation not permitted`; the process terminated, output was correctly
partial, and the test did not accept success. Nmap's upstream implementation
uses `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)` followed by RTM_GETROUTE:
https://svn.nmap.org/nmap/libnetutil/netutil.cc

The loopback fixture now selects an explicit route-socket variant of the child
filter: AF_NETLINK (16) with NETLINK_ROUTE (0) is allowed, while other netlink
protocols and AF_PACKET remain denied. The original disconnected probe's
default filter is unchanged. No CAP_NET_ADMIN or other new capability is added.
This is not a seccomp payload-level read-only whitelist: kernel authorization
must reject routing changes. Before Nmap runs, a fixed child verifies a route
lookup and requires a new-route request to return EPERM. That attempted route
change is confined to the disposable loopback namespace; it cannot affect host
routes. An unexpected result fails and tears down the namespace before scanning.

Native libseccomp tests compile both filters. Offline tests cover allowed and
forbidden protocol/family combinations, including denied packet and other
netlink sockets. The opt-in kernel test `kali_netlink_route_fixture_safety`
separately verifies the route-query/mutation boundary without invoking Nmap.

Kali subsequently passed the route safety check but Nmap failed at
`if_indextoname(1)`. A separate child diagnostic confirmed protocol-0 IPv4
datagram sockets returned EPERM while protocol-17 sockets successfully resolved
the same interface to `lo`. The loopback-only variant now also permits IPv4
SOCK_DGRAM protocol 0, the kernel's default UDP protocol, for libc interface
lookup. Protocol-0 RAW/STREAM sockets remain denied, including socket type flags;
the default disconnected probe is unchanged. The route safety test now requires
interface-name lookup to succeed before proceeding. No capabilities were added.

Run both kernel checks by replacing the final `-k` expression above with:

```bash
-k 'kali_netlink_route_fixture_safety or kali_nmap_udp_loopback_compatibility'
```

Neither the route-socket variant nor a successful lookup proves Nmap capture
compatibility or authorizes external UDP dispatch. Further blocked socket paths
must be reviewed individually; do not enable arbitrary socket families.
