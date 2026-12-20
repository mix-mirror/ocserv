---
title: test authorship and quality requirements
generator: requirements-elicitation
process: all
id-prefix: REQ-TEST
sources:
  - AGENTS.md
  - tests/meson.build
  - tests/common.sh
  - tests/ns.sh
  - tests/cipher-common.sh
  - tests/random-vpnnet.sh
  - tests/random-net.sh
  - tests/random-net2.sh
  - tests/check-test-addresses.py
  - tests/scripts/vpnc-script
  - tests/oc-client.py
  - .gitlab-ci.yml
  - meson_options.txt
---

# Test Authorship and Quality Requirements

These requirements constrain how tests in `tests/` are written, independent
of which subsystem they cover — they are what make every other document's
"Acceptance" criteria trustworthy rather than decorative. They are grouped
in four categories:

| Category | Governs |
|----------|---------|
| `MR` | what a change must bring in tests |
| `USE` | how a test is written: the language it is in and the harness services it must use instead of implementing them |
| `ENV` | what a test does when its environment does not meet a precondition |
| `LIB` | what the test harness (`tests/common.sh`, `tests/ns.sh`, the generated-network subsystem, `tests/oc-client.py`) must provide, so that `USE` can require its use |

This document previously used the IDs `REQ-GEN-TEST-001` to
`REQ-GEN-TEST-014`. They are withdrawn, not reused; the last section maps
each to its successor.

## MR — what a change must bring

### REQ-TEST-MR-001 — Every feature or fix MUST have both a positive and a negative test; tests MUST be self-diagnosing and registered in `tests/meson.build`

**Requirement:** No feature addition or bug fix is complete without tests.
The following apply to all tests in `tests/`:

  (a) **Coverage**: every new feature or changed behavior MUST have at least
      one positive test (the correct behavior is exercised and confirmed) and
      at least one negative test (invalid input or error conditions are
      correctly rejected). For `SEC`, `AUTH`, and `IPC` changes, the negative
      test is the more important of the two and MUST be written first.
  (b) **Bug-fix test order**: for a bug fix, the reproducing test MUST be
      written and confirmed to fail against the unmodified code before the fix
      is applied. A test written after the fix cannot demonstrate it is
      meaningful.
  (c) **Self-diagnosing output**: a test failure MUST be explainable from the
      test's own output without local reproduction. Shell tests MUST print what
      they were testing and why it failed (e.g.
      `echo "FAIL: expected exit 0, got $ret"`). C unit tests MUST print the
      failing condition and relevant values before returning non-zero. Tests
      that exit non-zero with no diagnostic output MUST NOT be accepted.
  (d) **Registration**: every new test MUST be registered in
      `tests/meson.build`. An unregistered test is not run by CI and provides
      no coverage guarantee.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** AGENTS.md (Testing New Functionality); `tests/meson.build`;
`tests/common.sh`
**Acceptance:** code-review — confirm for every MR that: (1) `tests/meson.build`
contains an entry for each new test file; (2) at least one test is a negative
case; (3) running the negative test against the pre-fix code produces a
non-zero exit and a human-readable failure message. CI runs all registered
tests on every MR; a passing CI run with no newly registered test for a
behavior change is itself a review finding.
**Links:** REQ-GEN-SEC-001, REQ-GEN-SEC-002

---

### REQ-TEST-MR-002 — Unit tests MUST couple only to a module's public contract; a test that a behavior-preserving refactor could break MUST NOT be merged

**Requirement:** A module's public contract is its header-declared
functions/vtables/types plus their documented input/output behavior.
Everything else — private constants, struct layout, internal control flow,
in-memory representation — is private surface.

A unit test MUST depend only on the public contract, or on private surface
explicitly promoted into the module's header for that purpose. A unit test
MUST NOT depend on private surface it reconstructs itself (by duplicating,
guessing, or imitating it) rather than references by compiler-checked
symbol.

**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** AGENTS.md (Design Principles — Locality of complexity; Testing
New Functionality)
**Acceptance:** code-review — for any test reaching past a module's header,
apply: *would a refactor that preserves the module's public-contract
behavior break this test?* If yes, it is a finding; resolve by promoting the
needed symbol into the header, or replacing the test with one that drives
the module only through its public contract.
**Links:** REQ-TEST-MR-001

---

## USE — how a test is written

### REQ-TEST-USE-001 — A test that starts ocserv MUST be a shell script built on `tests/common.sh` and MUST take every service the harness provides from it; it MUST NOT implement one itself

**Requirement:** A test that starts ocserv MUST be a shell script that
sources `tests/common.sh`, directly or through `tests/cipher-common.sh`
(`REQ-TEST-LIB-002`), and MUST obtain each of the following from the
harness:

  (a) **Starting ocserv**, in one of two ways: through a `launch_*` helper
      of `tests/common.sh` (`REQ-TEST-LIB-001`), or in the server namespace
      that `tests/ns.sh` sets up, as `${CMDNS2} ${SERV} … &`
      (`REQ-TEST-LIB-002`).
  (b) **Its port**, from `eval "${GETPORT}"` (`REQ-TEST-USE-004`).
  (c) **Its configuration**, from a template in `tests/data/` materialized
      with `update_config()`'s `@PLACEHOLDER@` substitution (`@SRCDIR@`,
      `@PORT@`, `@USERNAME@`, etc.), so the same test config works
      unmodified across out-of-tree builds, parallel build directories, and
      CI runners. A test MUST NOT write a config file containing a literal
      absolute path, username, or port baked in by the test author. The
      same applies to a per-user or per-group configuration directory
      (`config-per-user`, `config-per-group`): its files MUST live under
      `tests/data/<dir>/` and be materialized with `update_config_dir <dir>`.
      A test using FreeRADIUS MUST call `update_raddb` before starting
      `radiusd`; the shared build-tree copy of `$RADDB_DIR` MUST NOT be
      used directly, since its `users` file contains placeholders.
  (d) **Networks and interface addresses**, from the generated-network
      subsystem (`REQ-TEST-USE-006`, `REQ-TEST-LIB-003`).
  (e) **Faked privilege and identity**, from the wrapper libraries
      (`REQ-TEST-USE-003`).
  (f) **Requests to ocserv**, sent with one of:
      - **openconnect**, for everything a conforming client does (see the
        Glossary in `doc/requirements/README.md`).
      - **`tests/oc-client.py`** (`REQ-TEST-LIB-004`), for what openconnect
        cannot be made to do or does not show: reporting what the server
        offered, and sending what a conforming client would not send — a
        value the server did not offer, a login stopped halfway, a request
        that breaks the protocol, a protocol openconnect does not speak
        (e.g. Cisco SVC), or oversized or malformed HTTP. A test that needs
        such a request MUST add a command to `oc-client.py`; it MUST NOT
        build the request itself with curl, an inline script or a new
        helper program. A test MUST run the tool through `oc_client` or
        `oc_run` of `tests/common.sh`, after calling `require_oc_client`.
      - **curl**, only for a request whose checked result is its HTTP
        status code or response headers alone, that carries no
        AnyConnect/OpenConnect message body and no credentials other than
        a cookie obtained by openconnect, and that stays within ocserv's
        HTTP limits — as in `tests/test-owasp-headers` and
        `tests/test-camouflage`. As the one exception, curl's
        `--negotiate` MAY carry out a real HTTP Negotiate (SPNEGO/GSSAPI)
        authentication, which the Python standard library cannot, as in
        `tests/test-gssapi`, `tests/test-gssapi-opt-cert` and
        `tests/test-gssapi-opt-pass`; a Negotiate exchange built from fixed
        tokens falls under `oc-client.py`. Any other curl request falls
        under `oc-client.py`.

      Out of scope of (f): TLS- and DTLS-level clients — `gnutls-cli`
      sending raw bytes or resuming a TLS session
      (`tests/test-http-smuggling`, `tests/test-mtu-connect`,
      `tests/resumption`) and `nc` replaying a DTLS hello
      (`tests/test-replay`); the OpenID Connect logins of `tests/test-oidc`
      and `tests/test-oidc-code-flow` and the latter's helper
      `tests/oidc-strap-client.c`; helper servers a test runs
      (`tests/oidc-mock-provider.py`, haproxy, radiusd) and the requests a
      test sends to them; packet capture (`tcpdump`); capability probes
      (`gnutls-cli --list`, `pkg-config`); and ocserv's own tools
      (`occtl`, `ocpasswd`).
  (g) **State kept between steps**, in a file no other test writes. Tests
      run in parallel from the same `build/tests` directory, so a file with
      a fixed name in the working directory is shared by every test that
      uses it. A file used by a single test may have a fixed name that
      identifies that test (e.g. `test-iroute.tmp` in `tests/test-iroute`);
      a helper run by several tests MUST take the file name from the
      calling test, as `tests/scripts/vpnc-script` takes
      `DEFAULT_ROUTE_FILE` (`REQ-TEST-LIB-001`). Otherwise one test's
      client can restore another test's route in its own namespace
      (`Cannot find device "ocen1c<pid>"`), leaving the client with no
      route to the server and the test hanging until the meson timeout.
  (h) **Cleanup**, through `fail`, `cleanup` or `cleanup_client_server`, or
      a `finish` function that `tests/ns.sh` runs on exit
      (`REQ-TEST-USE-005`).

**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** `tests/common.sh` (`update_config()`, `update_config_dir()`,
`update_raddb()`, `launch_simple_server()`, `launch_simple_sr_server()`,
`launch_simple_pam_server()`, `GETPORT`, `require_oc_client()`,
`oc_client()`, `oc_run()`, `DEFAULT_ROUTE_FILE` export); `tests/ns.sh`;
`tests/cipher-common.sh`; `update_config` is used by 119 of the test
scripts in `tests/`; `tests/test-vhost-select-group` as the reference
consumer of `oc-client.py`; CI job 16818030683, where `disconnect-user`
timed out after restoring the default route saved by `disconnect-user2`;
maintainer decision recorded with this requirement.
**Acceptance:** code-review — for each new or changed test that starts
ocserv, confirm it is a shell script that sources `tests/common.sh`; that
it starts ocserv through a `launch_*` helper or `${CMDNS2}` after sourcing
`tests/ns.sh`; that its config and any per-user/per-group directory or
raddb are materialized by `update_config`/`update_config_dir`/
`update_raddb`, not `cp`'d or hand-written with resolved values; that
every request it sends to ocserv goes through openconnect, `oc-client.py`,
or a curl request meeting (f); and that no inter-step state file in the
working directory is written by more than one test, whether directly or
through a shared helper script or template.
**Links:** REQ-TEST-USE-002, REQ-TEST-USE-003, REQ-TEST-USE-004,
REQ-TEST-USE-005, REQ-TEST-USE-006, REQ-TEST-LIB-001, REQ-TEST-LIB-002,
REQ-TEST-LIB-003, REQ-TEST-LIB-004, REQ-GEN-STYLE-005

---

### REQ-TEST-USE-002 — Code under `tests/` MUST be shell, C or Python, each in its role; Python MUST be used only for what shell and the existing tools cannot do

**Requirement:** Each file of code under `tests/` MUST be one of:

  (a) **Shell**: every test that starts ocserv (`REQ-TEST-USE-001`), the
      harness itself, scripts the client or ocserv runs
      (`tests/scripts/vpnc-script`, the `connect-script` of
      `tests/connect-script`), and tests of ocserv's tools and scripts that
      do not start ocserv (`tests/ocpasswd-test`, `tests/test-fw-script`).
  (b) **C**: a unit test of a module under `src/` (`REQ-TEST-MR-002`), or
      code that a shell test loads or runs: an `LD_PRELOAD` shim
      (`tests/mptcp-shim.c`, `tests/syslog-shim.c`), a PAM module
      (`tests/pam-abort-mod.c`), or a helper program
      (`tests/oidc-strap-client.c`, `tests/generate_oidc_test_data.c`).
  (c) **Python**, only for a step that shell, openconnect, the existing
      tools and the tools out of scope of `REQ-TEST-USE-001`(f) cannot
      perform, and only as a tool: a client that a shell test runs
      (`tests/oc-client.py`, `REQ-TEST-LIB-004`), a mock server
      (`tests/oidc-mock-provider.py`, `tests/occtl-fake-server.py`), a data
      generator (`tests/mkmmdb.py`), a checker that examines the source tree
      (`tests/check-*.py`), or an inline `python3` invocation in a shell
      test that processes the test's own data (`tests/bandwidth`,
      `tests/test-oidc-code-flow`). The shell test does the setup through
      the harness and runs the Python tool for that step only. A Python
      tool MUST use only the Python standard library (`REQ-GEN-TECH-005`)
      and MUST NOT start ocserv. A step that an existing tool almost
      performs MUST be added to that tool, not to a new one. A merge
      request that adds Python code MUST state which step shell and the
      existing tools cannot perform. A shell test that needs python3 MUST
      skip when it is missing (`REQ-TEST-ENV-001`).

No other language MAY be used under `tests/`.
**Strength:** MUST / MUST NOT / MAY
**Status:** DERIVED
**Source:** `tests/meson.build` (`unit_tests`, `always_scripts`,
`cwrap_scripts`); `tests/common.sh`
(`require_oc_client()`); `tests/oc-client.py`, `tests/oidc-mock-provider.py`,
`tests/occtl-fake-server.py`, `tests/mkmmdb.py`,
`tests/check-test-addresses.py`, `tests/check-config-scope.py` (imports);
maintainer decision recorded with this requirement.
**Acceptance:** code-review — for each new file of code under `tests/`,
confirm it falls in one of (a)–(c); for new Python code, confirm the merge
request states the step shell and the existing tools cannot perform, that
a shell test runs it after doing its setup through the harness, and that
it imports only standard-library modules.
**Links:** REQ-TEST-USE-001, REQ-TEST-LIB-004, REQ-TEST-ENV-001,
REQ-GEN-TECH-005, REQ-GEN-STYLE-005

---

### REQ-TEST-USE-003 — A test needing root privilege, a network identity, system users/groups, or a PAM stack MUST use the project's wrapper libraries with the least privilege that suffices; it MUST NOT touch real system state

**Requirement:** ocserv's test suite provides `socket_wrapper`,
`uid_wrapper`, `nss_wrapper`, and `pam_wrapper` (via `cwrap`) specifically so
tests can fake a network interface, root privilege, system users/groups, or
a PAM service without touching real system state. A test that needs any of
these MUST use the existing `LD_PRELOAD` wrapper plus the corresponding
`common.sh` helper (`launch_simple_sr_server`, `launch_simple_pam_server`,
etc.), consistent with `REQ-GEN-TECH-005`'s bar on new external
dependencies. It MUST NOT mutate real `/etc/passwd`/`/etc/group`, bind to a
real network interface, or otherwise touch system state outside the
wrapper sandbox to achieve isolation.

A test MUST be written to need as little privilege as the property under
test allows. If `NO_NEED_ROOT` plus the wrapper libraries can exercise the
behavior, the test MUST use that path instead of requiring root. Root, real
namespaces (`tests/ns.sh`), or other CI-only setup MUST be justified by the
property under test itself (e.g. an actual TUN device or network namespace)
— they MUST NOT be reached for as a default that avoids writing the
unprivileged path.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** `tests/common.sh` (`launch_simple_pam_server()`,
`launch_simple_sr_server()`, root check gated by `NO_NEED_ROOT`);
`tests/meson.build` `have_cwrap`/`have_cwrap_pam` gating; used by 53 test
scripts; 60 of the test scripts in `tests/` run under `NO_NEED_ROOT` with
wrapper libraries rather than requiring real root.
**Acceptance:** code-review, local — confirm any new test requiring
elevated/faked privilege sources one of `common.sh`'s `launch_simple_*`
helpers rather than shelling out to real `sudo`/`useradd`/interface
configuration. For a new test requiring root, confirm and record why
`NO_NEED_ROOT` + wrapper libraries cannot exercise the same behavior (e.g.
it genuinely needs a TUN device, a real network namespace, or another
capability the wrapper libraries do not fake). Absent that justification,
the test MUST be rewritten to the unprivileged path.
**Links:** REQ-TEST-USE-001, REQ-TEST-LIB-001, REQ-TEST-ENV-001,
REQ-GEN-TECH-005

---

### REQ-TEST-USE-004 — A test that binds a TCP/UDP port MUST obtain it from `GETPORT`; it MUST NOT use a fixed port unless the protocol under test requires one, and then only inside its own network namespace

**Requirement:** meson runs tests in parallel by default. A test that binds
ocserv (or any helper) to a hardcoded port number will intermittently
collide with another test's listener. A test that needs a port MUST obtain
one with `eval "${GETPORT}"` from `tests/common.sh` (`REQ-TEST-LIB-001`),
never a literal port number and never its own unused-port probe.

A test MAY use a fixed port only when the behavior under test cannot be
exercised on any other port, and then only when the port is bound inside
the test's own network namespace (`tests/ns.sh`), where no other test can
bind it; a comment next to the assignment MUST state why the port cannot be
avoided. `tests/kerberos` is the one such test: it fixes `PORT=443`
because KKDCP requires it.
**Strength:** MUST / MUST NOT / MAY
**Status:** DERIVED
**Source:** `tests/common.sh` (`GETPORT`, `check_if_port_in_use()`); used by
120 of the test scripts in `tests/`; `tests/kerberos` (`PORT=443` after
sourcing `tests/ns.sh`); maintainer decision recorded with this
requirement.
**Acceptance:** code-review, local — confirm the new test evaluates
`"${GETPORT}"` before binding any port, and that no numeric literal is
assigned to `PORT`/`ADDRESS:PORT` except in a test that sources
`tests/ns.sh` and states next to it why the port cannot be avoided.
**Links:** REQ-TEST-USE-001, REQ-TEST-LIB-001, REQ-TEST-LIB-002

---

### REQ-TEST-USE-005 — A test MUST terminate every process it started and remove every resource it created, on both the pass and the fail path

**Requirement:** A test that launches an ocserv process tree (main, its
forked workers, sec-mod) MUST ensure every one of those processes is
terminated, and every resource it created (config file, socket-wrapper
directory, PAM-wrapper directory, network namespace) is removed, regardless
of whether the test passes or fails. It MUST do so with the harness:
`common.sh`'s `fail()`/`cleanup()`/`cleanup_client_server()` helpers, called
directly or from a `trap`, or, for a test using `tests/ns.sh`, a `finish`
function that `ns.sh`'s exit trap runs (`REQ-TEST-LIB-002`). The outcome
MUST hold on every exit path, including an unexpected early exit. A leaked
server process holds its port and socket/PAM-wrapper directories open,
which can cause unrelated later tests in the same run to fail for a reason
that has nothing to do with what they test.
**Strength:** MUST
**Status:** DERIVED
**Source:** `tests/common.sh` (`fail()`, `cleanup()`,
`cleanup_client_server()`, the fallback `trap` on the launch-failure path);
`tests/ns.sh` (`nsfinish()`); `tests/test-pam-abort` as a representative
caller (`PID=$!` captured at launch, `fail $PID "..."` on the failure
branch, `cleanup` on the success path).
**Acceptance:** code-review, local — trace every exit point in the new
test (including the top-level failure of any command not wrapped in
`|| fail ...`) and confirm the server PID(s) captured at launch are killed
on each one. Running the test and checking `ps`/`pgrep ocserv` afterward
MUST show no surviving process.
**Links:** REQ-TEST-USE-001, REQ-TEST-LIB-001, REQ-TEST-LIB-002

---

### REQ-TEST-USE-006 — A test MUST take addresses configured on an interface from the generated-network subsystem and use documentation ranges for all other addresses; it MUST NOT hardcode any other address

**Requirement:** An IPv4 or IPv6 address or network in a test — its
script (including expected values in assertions and failure messages),
its `tests/data/` configuration template, its per-user/per-group
configuration templates, or the RADIUS `users` file — falls in one of
two classes:

  (a) **Configured on an interface**, on the host or in a test's network
      namespace: `ipv4-network`, `ipv6-network`, `explicit-ipv4`,
      `explicit-ipv6`, RADIUS `Framed-IP-Address`/`Framed-IPv6-Prefix`,
      `ns.sh` endpoint addresses, and any other address the test itself
      assigns to an interface. These MUST be derived from the
      variables of the generated-network subsystem (`REQ-TEST-LIB-003`) —
      `VPNNET`, `VPNNET6`, any network from `alloc_vpnnet4`/
      `alloc_vpnnet6` and their `_BASE`/`_ADDR` forms, and for namespace
      tests `ADDRESS`, `CLI_ADDRESS`, `ADDRESS2`, `CLI_ADDRESS2` — and
      reach configuration files through the placeholders of
      `REQ-TEST-LIB-001`. Hosts and sub-networks inside a generated IPv4
      network are written relative to it (e.g. `@VPNNET_BASE@.4/30` in a
      template, `${VPNNET_BASE}.10` in a script). This holds even when
      the test creates no TUN device, if its template is shared with a
      test that does.
  (b) **Data only**, never configured on an interface of the machine
      running the test: routes and `no-route`/`iroute` entries pushed to
      a client, DNS/NBNS servers, split-DNS entries, and the address pool
      of a test that creates no TUN device. These MUST either be derived
      from a generated network as in (a) — e.g. a route to, or a DNS
      server in, the VPN network itself — or use documentation ranges:
      `192.0.2.0/24`, `198.51.100.0/24` or `203.0.113.0/24` (RFC 5737);
      `198.18.0.0/15` (RFC 2544) only when a prefix shorter than `/24`
      or more distinct networks than the RFC 5737 ranges provide are
      needed; and `2001:db8::/32` (RFC 3849) for IPv6. Distinct networks
      in the original test MUST stay distinct after conversion.

A test MUST NOT contain any other literal address, so that it can never
collide with the local network of the machine running it.

Out of scope: loopback addresses (`127.0.0.0/8`, `::1`) and
socket_wrapper's interface addresses (`fd00::5357:5f00/120`); the
unspecified addresses and default routes (`0.0.0.0/0`, `::/0`, and
`2000::/3`, which ocserv itself sends to Apple clients as the IPv6
default route);
netmasks and prefix lengths; IPv6 link-local addresses (`fe80::/10`),
which are scoped to one interface and cannot collide; C unit tests
(`tests/*.c`), and shell tests whose addresses are only input data to the
script under test (`tests/test-fw-normalize-route`,
`tests/test-fw-script`).
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** `tests/random-vpnnet.sh`, `tests/random-net.sh`,
`tests/check-test-addresses.py`; `tests/test-ipv4-p2p` as the reference
consumer; maintainer decision recorded with this requirement.
**Acceptance:** CI — `tests/check-test-addresses.py`, run by the
`test-addresses-check` job in the `preliminaries` stage of
`.gitlab-ci.yml`, scans every file under `tests/` except C sources,
certificates and the out-of-scope files above, reports each literal outside
the allowed ranges as `file:line: literal`, and passes. local, negative —
add an untracked file under `tests/` containing `VPNNET=192.168.7.0/24` and
confirm the check prints `tests/<file>:<line>: 192.168.7.0` and exits 1.
code-review — for each literal the check accepts
because it is in a documentation range, confirm it is data only (class
(b)); a class (a) value in a documentation range is a finding. local — run
a converted test twice and confirm from its printed banner that different
networks were used and both runs pass.
**Links:** REQ-TEST-USE-001, REQ-TEST-LIB-001, REQ-TEST-LIB-003

---

## ENV — unmet preconditions

### REQ-TEST-ENV-001 — A test whose precondition is unmet MUST `exit 77` (SKIP), and at least one primary CI job MUST meet it; a missing hard test dependency MUST fail the test instead

**Requirement:** After minimizing its precondition per `REQ-TEST-USE-003`,
a test may still have one genuinely necessary to its current run — missing
root, a missing optional tool (python3 for `oc-client.py` or an inline
step, `ip netns`, iperf3), a kernel feature (MPTCP), or an LD_PRELOAD
mechanism incompatible with the active sanitizer. When that precondition is
unmet, the test MUST `exit 77`. It MUST NOT `exit 0` (a false pass hiding
zero coverage) and MUST NOT run anyway and fail for an unrelated reason (a
false fail indistinguishable from a real regression).

`exit 77` covers an unmet precondition of *this run*, not a standing
exemption from ever being executed. Whatever precondition remains MUST be
satisfied by at least one job in the project's primary CI matrix, so the
test actually runs there. A test whose precondition also fails in every CI
job is not exercising anything and MUST be fixed — narrow the precondition,
or add/adjust a CI job that satisfies it — rather than left to skip
silently everywhere. Build configurations that disable a whole precondition
class on purpose (`-Droot-tests=false`, used only for the feature-minimal
and FreeBSD jobs) are the documented, scoped exception; they MUST NOT be
read as license for an individual test to avoid execution.

A hard test dependency is not a precondition: it is present in every CI
image, so its absence is a broken test environment, and skipping would
silently drop the coverage of every test that uses it. Its absence MUST
fail the test with a message naming it. The hard test dependencies are
openconnect and `ss` or `netstat` (`REQ-TEST-LIB-001`), and `ipcalc` and
`ip` (`REQ-TEST-LIB-003`).
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** `tests/common.sh` (no-root skip, ASAN/ld-preload-incompatible
skip, openconnect check, `have_port_finder()`, `require_oc_client()`);
`tests/ns.sh` (root, `ip netns` and Linux skips); the same `exit 77`
pattern recurs in 60 files across `tests/`; `meson_options.txt`
(`root-tests` defaults `true`); `.gitlab-ci.yml` — every primary platform
job (Debian, Ubuntu, Fedora, CentOS, Alpine, seccomp, asan, ubsan, …) runs
root-requiring tests with that default, executing as root in an
otherwise-unprivileged container; `-Droot-tests=false` appears only in
`MINIMAL_OPTIONS` and the `.FreeBSD` template; `tests/random-vpnnet.sh`
(`ipcalc` and `ip` lookup); `README.md` (build dependencies).
**Acceptance:** code-review, local — grep the new test for its environment
precondition checks; confirm each unmet precondition path is `exit 77`
before any assertion runs. Running the test locally without root (where
`NO_NEED_ROOT` is not set) MUST print the skip reason and exit 77, not hang
or fail. CI-config review — confirm at least one job in the primary matrix
in `.gitlab-ci.yml` satisfies the new test's precondition (i.e. the test is
not `-Droot-tests=false`'d, nor excluded by a `--no-suite`/`except` rule, in
every job that would otherwise reach it).
**Links:** REQ-TEST-MR-001, REQ-TEST-USE-003, REQ-TEST-LIB-001,
REQ-TEST-LIB-003

---

## LIB — what the harness provides

### REQ-TEST-LIB-001 — `tests/common.sh` MUST provide configuration materialization, port allocation, server launch and cleanup, and the `oc-client.py` wrappers

**Requirement:** When sourced, `tests/common.sh` MUST:

  (a) **Environment**: export `DEFAULT_ROUTE_FILE` as
      `./defaultroute.<test name>.<test PID>`, which
      `tests/scripts/vpnc-script` MUST use to save and restore the default
      route, falling back to `./defaultroute` only when it is unset
      (manual use outside the test suite); exit 1 when openconnect is not
      found; exit 77 when not root unless `NO_NEED_ROOT` is set; with
      `DISABLE_ASAN_BROKEN_TESTS=1`, set `ISOLATE_WORKERS=false` and
      `@ASAN_WORKER_MEMORY@` to `limit-worker-memory = false`, and exit 77
      when the test needs socket_wrapper; with `NO_NEED_ROOT` or
      `NEED_SOCKET_WRAPPER`, set up a per-run socket_wrapper directory,
      `ADDRESS=127.0.0.2`, and run openconnect under socket_wrapper.
  (b) **Configuration**: `update_config FILE` copies `tests/data/FILE` to a
      per-run file, substitutes its placeholders and sets `CONFIG` to it;
      `update_config_dir DIR` does the same for every file of
      `tests/data/DIR` and sets `CONFIG_PER_USER_DIR` (referenced from the
      server config as `@CONFIG_PER_USER_DIR@`); `update_raddb` copies
      `$RADDB_DIR` into a private directory, substitutes its `users` file,
      removes group and world write permission (which FreeRADIUS
      requires), and points `RADDB_DIR` at the copy. Generated networks
      reach templates through `@NAME@`, `@NAME_BASE@` and `@NAME_ADDR@`
      for every network `NAME` in `VPNNET_VARS` (`REQ-TEST-LIB-003`), plus
      the older aliases `@VPNADDR@` and `@VPNADDR6@`. When a template uses
      a `@VPN…@` placeholder whose variable is not set, the substitution
      MUST fail the test with a message naming the placeholder; it MUST
      NOT substitute an empty string.
  (c) **Port**: `GETPORT`, evaluated by the test, sets `PORT` to a random
      port between 2000 and 65000, redrawn while `check_if_port_in_use`
      finds it in the output of `ss` or `netstat`; `have_port_finder` MUST
      exit 1 when neither is found.
  (d) **Launch**: `launch_simple_server`, `launch_simple_sr_server`
      (socket_wrapper and uid_wrapper), `launch_simple_pam_server` and
      `launch_simple_sr_pam_server` (pam_wrapper, nss_wrapper and
      uid_wrapper, with the PAM service of `TEST_PAMDIR`) and
      `launch_simple_debug_server` (under valgrind) start `$SERV` in the
      background, with its output discarded unless `VERBOSE` is 1 or more.
  (e) **Cleanup**: `fail PID MESSAGE` prints the message, kills `PID` and
      exits 1; `cleanup` kills `$PID`, waits for it, removes the wrapper
      directories, `CONFIG` and the `oc-client.py` output files, and
      returns non-zero if the kill failed; `cleanup_client_server` kills
      the client of `CLIPID` before the server, so that the worker sees the
      disconnect and exits cleanly, then kills `$PID`, waits up to 10
      seconds and kills it with SIGKILL if it is still running, and
      removes `PIDFILE`, `DEFAULT_ROUTE_FILE` and `CONFIG`.
  (f) **Client tool**: `require_oc_client` skips the test
      (`REQ-TEST-ENV-001`) when python3 is missing; `oc_client` runs
      `tests/oc-client.py` against `ADDRESS:PORT`, under socket_wrapper when
      the test uses it and under `OC_CMDNS` when set; `oc_run` keeps what
      it observed in `OC_OUT` and its exchange in `OC_LOG`; `oc_fail`
      prints both, and the server log when `SERVER_LOG` names one, before
      failing the test (`REQ-TEST-MR-001`(c)); `oc_expect`,
      `oc_expect_not` and `oc_value` check and read the output of the last
      `oc_run`.
  (g) **Waiting**: `wait_ns_port` and `wait_file_contents` poll for a
      listening port in the server namespace or a pattern in a file, and
      exit 1 with a message on timeout.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** `tests/common.sh` (`DEFAULT_ROUTE_FILE` export,
`_subst_placeholders()`, `update_config()`, `update_config_dir()`,
`update_raddb()`, `fail()`, `launch_simple_pam_server()`,
`launch_simple_sr_pam_server()`, `launch_simple_sr_server()`,
`launch_simple_server()`, `launch_simple_debug_server()`, `cleanup()`,
`cleanup_client_server()`, `require_oc_client()`, `oc_client()`, `oc_run()`,
`oc_fail()`, `oc_expect()`, `oc_expect_not()`, `oc_value()`,
`have_port_finder()`, `check_if_port_in_use()`, `wait_ns_port()`,
`wait_file_contents()`, `GETPORT`); `tests/scripts/vpnc-script`
(`set_default_route()`, `reset_default_route()`); `tests/data/raddb/users`.
**Acceptance:** local, negative — call `update_config` on a template
containing `@VPNNET@` without sourcing `random-vpnnet.sh`; confirm it prints
`FAIL: … uses @VPNNET@ but VPNNET is not set …` and exits 1. local — after
materialization no `@PLACEHOLDER@` remains in the generated files. Running
`disconnect-user` and `disconnect-user2` concurrently (`meson test -C build
disconnect-user disconnect-user2 --repeat 10`) MUST show no `Cannot find
device` message in either test's log and no timeout.
**Links:** REQ-TEST-USE-001, REQ-TEST-USE-004, REQ-TEST-USE-005,
REQ-TEST-ENV-001, REQ-TEST-LIB-003, REQ-TEST-LIB-004

---

### REQ-TEST-LIB-002 — `tests/ns.sh` MUST provide isolated client and server namespaces and remove them on exit; `tests/cipher-common.sh` MUST build the cipher tests on the harness

**Requirement:** `tests/ns.sh`, sourced after `common.sh` and
`random-net.sh` (and `random-net2.sh` for a second pair of endpoints),
MUST:

  (a) exit 77 when not run as root, when `ip netns` is not usable, or when
      not on Linux (`REQ-TEST-ENV-001`);
  (b) create two client namespaces and one server namespace, connected by
      two veth pairs, with names derived from the test's PID so that tests
      running in parallel do not collide; assign `CLI_ADDRESS` and
      `ADDRESS` (and `CLI_ADDRESS2`/`ADDRESS2` when set) and default
      routes; confirm reachability with `ping`, failing the test if setup
      fails; and set `CMDNS1`, `CMDNS2` and `CMDNS3` to run a command in
      the first client, the server and the second client namespace;
  (c) install an `EXIT` trap that deletes the veth links and namespaces
      and then calls the test's `finish` function, which the test MUST
      define before sourcing `ns.sh` and MUST NOT replace by installing its
      own `EXIT` trap afterwards;
  (d) provide `reset_client_routes`, which restores the first client
      namespace's routes after a server-initiated teardown in which the
      client's vpnc-script did not run.

`tests/cipher-common.sh` is the shared body of the cipher tests: it
sources `common.sh`, evaluates `GETPORT`, sources `random-net.sh` and
`ns.sh`, materializes `TEST_CONFIG` (default `test-ciphers.config`) with
`update_config`, starts ocserv in the server namespace and connects with
the ciphers the calling test sets in `CIPHER_NAME`, `CIPHER12_NAME` and
`GNUTLS_NAME`.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** `tests/ns.sh` (`nsfinish()`, `reset_client_routes()`,
`CMDNS1`/`CMDNS2`/`CMDNS3`); `tests/cipher-common.sh`; used by 56 of the
test scripts in `tests/`.
**Acceptance:** code-review — for each new or changed test sourcing
`tests/ns.sh`, confirm it defines `finish` before sourcing it and installs
no `EXIT` trap afterwards. local — after a namespace test exits, `ip netns
list` shows none of its `ocserv-*-tmp-<pid>` namespaces.
**Links:** REQ-TEST-USE-001, REQ-TEST-USE-005, REQ-TEST-ENV-001,
REQ-TEST-LIB-003

---

### REQ-TEST-LIB-003 — The generated-network subsystem MUST provide distinct random private networks that no local route overlaps; its `ipcalc` and `ip` are hard test dependencies

**Requirement:** The subsystem consists of three shell fragments that a
test sources after `common.sh`:

  (a) `tests/random-vpnnet.sh` MUST allocate `VPNNET`, a random IPv4 `/24`
      from the private ranges of RFC 1918 (`ipcalc -r 24`), and
      `VPNNET6`, a random IPv6 `/112` from the unique-local range
      `fc00::/7` (`ipcalc -r 112`). It MUST define `alloc_vpnnet4 NAME`
      and `alloc_vpnnet6 NAME`, which allocate a further network of the
      same kind into `NAME`. For every allocated `NAME` it MUST set
      `NAME_BASE`, the network address without its last all-zero octet
      (IPv4, e.g. `10.22.134`) or group (IPv6, ending in `:`), and
      `NAME_ADDR`, the server address: the first host address
      (`NAME_BASE` followed by `.1`) for IPv4, and the network address
      itself for IPv6 (`REQ-MAIN-NET-006`), and it MUST append `NAME` to `VPNNET_VARS` so that
      `update_config` substitutes it (`REQ-TEST-LIB-001`). It MUST also
      set `VPNADDR` and `VPNADDR6` to `VPNNET_ADDR` and `VPNNET6_ADDR`.
      It MUST NOT modify `ADDRESS` or `CLI_ADDRESS`, so a test using
      socket_wrapper keeps the loopback address set by `common.sh`.
  (b) `tests/random-net.sh` MUST provide everything in (a) and
      additionally set `ADDRESS` and `CLI_ADDRESS` to random private
      `/32` addresses for use as `ns.sh` endpoints.
  (c) `tests/random-net2.sh`, sourced after (b), MUST additionally set
      `ADDRESS2` and `CLI_ADDRESS2` the same way.

A drawn network or endpoint address MUST be discarded and redrawn while
a route in any routing table of the network namespace running the test
overlaps it, or while it equals a network or address already allocated
by the same test. A route overlaps the drawn prefix when it lies inside
it (`ip route show table all root PREFIX`) or covers it
(`ip route show table all match PREFIX`); this includes the addresses of
local interfaces, which appear in the `local` table. Default-like
covering routes are ignored: `default` and any route whose prefix is
shorter than the private block the draw comes from (`/8` for IPv4, `/7`
for IPv6), such as the `0.0.0.0/1` split default of a VPN client —
otherwise every draw would be rejected on such a host.

The subsystem MUST use `ipcalc-ng`, falling back to `ipcalc`, found in
`PATH`, and `ip` (iproute2), found in `PATH` with `/usr/sbin` and `/sbin`
appended. When no `ipcalc` is found, it MUST print `ipcalc was not found`
and `exit 1`; when `ip` is not found, it MUST print `ip was not found` and
`exit 1`. It MUST NOT `exit 77`: both are hard test dependencies
(`REQ-TEST-ENV-001`).

The check MUST fail closed: if `ip` exits non-zero, the subsystem MUST
print the failing command and `exit 1`; it MUST NOT treat a failed query
as "no route". If 100 consecutive draws for one variable are rejected,
it MUST print that no free network was found and `exit 1` rather than
loop forever. It MUST print every allocated network and address to
standard output, so that a failing test's log identifies them
(`REQ-TEST-MR-001`(c)).

Known limitations, accepted as-is: networks reachable only through a
default-like route (e.g. a remote site behind the default gateway) are
not detected — the more specific route to the generated network wins on
the test host, and `ns.sh` configures it in isolated namespaces anyway;
and two tests running in parallel may draw the same network (the IPv4
draw space is about 70,000 `/24` networks).
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** `tests/random-vpnnet.sh` (`_is_routed()`, `_alloc_vpnnet()`,
`_alloc_addr()`, `ipcalc` and `ip` lookup), `tests/random-net.sh`,
`tests/random-net2.sh`, `tests/common.sh` (`_subst_placeholders()`);
`README.md` (build dependencies: `ipcalc-ng` and `iproute2` on
Debian/Ubuntu, `ipcalc` and `iproute` on Fedora/RHEL)
**Acceptance:** local — with `ADDRESS=127.0.0.2` set, source
`random-vpnnet.sh`, call `alloc_vpnnet4 VPNNET2`, and confirm: `ADDRESS`
is unchanged and `CLI_ADDRESS` unset; `"${VPNNET_BASE}.0/24" = "$VPNNET"`
and `VPNADDR = VPNNET_ADDR = ${VPNNET_BASE}.1`; `VPNNET6` ends in `/112`
and `VPNADDR6` equals the network address of `VPNNET6`; `VPNNET2 != VPNNET`; and a template
containing `@VPNNET2@ @VPNNET2_BASE@.9 @VPNNET2_ADDR@` is materialized by
`update_config` with those values. Source `random-net.sh` and confirm
`ADDRESS` and `CLI_ADDRESS` are set to addresses different from
`127.0.0.2`. In a fresh network namespace with routes covering
`10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/17` and a `0.0.0.0/1`
route, confirm `VPNNET` falls in `192.168.128.0/17`. With an `ip` in
`PATH` that exits 1, confirm the subsystem prints the failing command
and exits 1. Run a test that sources `random-vpnnet.sh` with a `PATH` that
contains neither `ipcalc` nor `ipcalc-ng`; confirm it prints `ipcalc was
not found` and exits 1. Likewise, with `ipcalc` available but no `ip` in
`PATH`, `/usr/sbin` or `/sbin`, confirm it prints `ip was not found` and
exits 1. CI — every test sourcing the subsystem prints the allocated
networks in its log.
**Links:** REQ-TEST-USE-006, REQ-TEST-ENV-001, REQ-TEST-LIB-001

---

### REQ-TEST-LIB-004 — `tests/oc-client.py` MUST use only the standard library, register each command in one function, and tell a refusal from a broken exchange by its exit code

**Requirement:** `tests/oc-client.py`, the client of
`REQ-TEST-USE-001`(f), MUST:

  (a) use only the Python standard library (`REQ-GEN-TECH-005`);
  (b) implement each command as one `cmd_<name>` function registered
      with the `@command` decorator, so that adding a command changes no
      other code of the tool, and state in its module docstring why the
      tool exists and what each exit code means;
  (c) exit 0 when the server did what the command checks for, 1 when
      the server refused, and 2, with the reason on standard error, on
      any other outcome. It MUST NOT exit 1 when the exchange failed for
      another reason (no connection, an unexpected response), so that a
      negative test cannot pass on a broken exchange.
**Strength:** MUST / MUST NOT
**Status:** DERIVED
**Source:** `tests/oc-client.py` (`Server`, `command`, `cmd_groups`,
`cmd_init`, `cmd_form`, `cmd_login`, `cmd_negotiate_fallback`,
`cmd_oversized`, `Tunnel`, `ConnectRefused`, `cmd_connect`, `cmd_cstp_echo`,
`cmd_cstp_malformed`, `main`); maintainer decision recorded with this
requirement.
**Acceptance:** code-review — confirm a new `oc-client.py` command is one
registered function and uses no module outside the standard library.
local, negative — `python3 tests/oc-client.py --address 127.0.0.1 --port P
groups`, with nothing listening on `P`, MUST exit 2 and print the reason
on standard error. local — in `tests/test-vhost-select-group`, the login
proposing `group3` MUST exit 0 and the one proposing `group4` MUST exit 1
(`REQ-CONFIG-CFG-009`).
**Links:** REQ-TEST-USE-001, REQ-TEST-USE-002, REQ-GEN-TECH-005,
REQ-GEN-STYLE-005

---

## Withdrawn identifiers

The requirements below were published under the `REQ-GEN-TEST` prefix and
withdrawn when this document was reorganized under `REQ-TEST`. Each ID is
kept reserved, not reused, for citation stability.

### REQ-GEN-TEST-001 — Every feature or fix MUST have both a positive and a negative test

**Status:** WITHDRAWN — moved unchanged to REQ-TEST-MR-001.

### REQ-GEN-TEST-002 — Unit tests MUST couple only to a module's public contract

**Status:** WITHDRAWN — moved unchanged to REQ-TEST-MR-002.

### REQ-GEN-TEST-003 — A test needing faked privilege MUST use the project's wrapper libraries

**Status:** WITHDRAWN — merged into REQ-TEST-USE-003.

### REQ-GEN-TEST-004 — A test MUST require the least privilege that suffices

**Status:** WITHDRAWN — merged into REQ-TEST-USE-003.

### REQ-GEN-TEST-005 — A test whose precondition is unmet MUST `exit 77`

**Status:** WITHDRAWN — merged into REQ-TEST-ENV-001.

### REQ-GEN-TEST-006 — A precondition that makes a test skip locally MUST be satisfied by the primary CI matrix

**Status:** WITHDRAWN — merged into REQ-TEST-ENV-001.

### REQ-GEN-TEST-007 — A test that binds a port MUST obtain it dynamically

**Status:** WITHDRAWN — replaced by REQ-TEST-USE-004, which adds the
fixed-port exception, and REQ-TEST-LIB-001(c).

### REQ-GEN-TEST-008 — A test's server config MUST be generated via `update_config()`

**Status:** WITHDRAWN — split into REQ-TEST-USE-001(c) (what a test must
do) and REQ-TEST-LIB-001(b) (what `update_config()` provides).

### REQ-GEN-TEST-009 — A test MUST terminate every process it started and remove every resource it created

**Status:** WITHDRAWN — moved to REQ-TEST-USE-005.

### REQ-GEN-TEST-010 — Interface addresses from the generated-network subsystem, documentation ranges for the rest

**Status:** WITHDRAWN — moved unchanged to REQ-TEST-USE-006.

### REQ-GEN-TEST-011 — The generated-network subsystem MUST provide distinct random private networks

**Status:** WITHDRAWN — merged into REQ-TEST-LIB-003.

### REQ-GEN-TEST-012 — `ipcalc` and `ip` are hard test dependencies

**Status:** WITHDRAWN — merged into REQ-TEST-LIB-003 and REQ-TEST-ENV-001.

### REQ-GEN-TEST-013 — Inter-step state MUST live in a file no other test uses

**Status:** WITHDRAWN — split into REQ-TEST-USE-001(g) and
REQ-TEST-LIB-001(a).

### REQ-GEN-TEST-014 — A test MUST act as a client of ocserv through openconnect or `tests/oc-client.py`

**Status:** WITHDRAWN — split into REQ-TEST-USE-001(f) (which client a
test uses) and REQ-TEST-LIB-004 (what `oc-client.py` provides).
