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
