# Gosung service safety and grant lifecycle

Gosung is being developed as an independent security product. Neluk is its first
integration ecosystem. Gosung owns policy enforcement, durable grants and
sessions, clock integrity, the service safety interlock, recovery, bounded
authorization leases, and independent watchdog enforcement.
Togal, Samaya, Melong, and Tsok are independent components. Gosung's service,
policy and watchdog have no dependency on those components, Teleport, Docker,
or Selkies. The disposable Chrome adapter and its live harness sit at the
resource boundary. Preserve source provenance and existing third-party license
notices. Proprietary distribution rights still require a separate provenance
and licensing audit.

The repository root executable runs the SQLite and YAML dependency smoke
checks. The Linux service, administrator utility, and watchdog live in
`cmd/gosung`, `cmd/gosungctl`, and `cmd/gosung-watchdog`. The disposable Chrome
supervisor lives in `cmd/gosung-chrome`. The separate native Linux AMD64
supervisor lives in `cmd/gosung-chrome-supervisor`.

## Offline verification

Run from the repository root using the provisioned native Go 1.25.14 toolchain
and the checked-in vendor directory.

```sh
export PATH="/workspaces/linkport-monitor/.go-toolchain/bin:$PATH"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1
export GOFLAGS=-mod=vendor GOMAXPROCS=2

go test ./...
go test -race ./...
go test -race ./internal/lifecycle -run '^Test(SQLite|Service)?Concurrent' -count=100
go test -race ./internal/lifecycle -run '^TestServiceCrash' -count=10
go test ./internal/lifecycle -run 'Schema.*Migration' -v
go test -race ./internal/ipc -count=10
go test -race ./internal/watchdog ./internal/lifecycle -run 'Watchdog|Gate|ConcurrentLease|LeaseGeneration' -count=10
go test -cover ./...
go vet ./...
go run .
go run ./cmd/gosung -h
go run ./cmd/gosungctl -h
go run ./cmd/gosung-watchdog -h
go run ./cmd/gosung-chrome -h
gofmt -l cmd internal integration
git diff --check
```

The `gofmt` command should print no paths. For new files that are still untracked,
run `git diff --no-index --check /dev/null <path>` for each file. A clean check
prints no diagnostics. Git can return status 1 because the file differs from
`/dev/null`. IPC integration tests need permission to bind and connect to Unix
sockets in temporary directories. They use the test process's Linux identity
and synthetic clocks.

## Policy configuration

`internal/policy.ParseYAML` accepts a single YAML mapping with all three fields.
`America/New_York` is the example timezone. A deployment must explicitly
configure its timezone.

```yaml
timezone: America/New_York
reward_minutes: 30
daily_cutoff: "19:00"
```

`timezone` must be `UTC` or a slash-qualified IANA name loadable by Go.
`reward_minutes` must be the decimal integer `30` and `daily_cutoff` the string `19:00`.
The parser rejects missing, unknown, duplicate, and incorrectly typed fields,
along with aliases, merge keys, and extra YAML documents.

## Time calculations

- The policy timezone determines the calendar date and its daily cutoff.
  Equivalent input instants give the same result across input timezones.
- The next local midnight uses the next calendar date. If a timezone transition
  skips midnight or a whole date, the result is the first instant on a later
  date. If midnight repeats, the first occurrence after the input wins.
- Redemption before cutoff gets the earlier of 30 elapsed minutes after
  redemption and the daily cutoff. Redemption at or after cutoff returns an
  error and a zero deadline. If a timezone transition repeats or skips 19:00,
  cutoff takes effect at the first instant the local clock reaches or passes it.
- A zero-value policy returns an error from every time calculation.

## Grant and session lifecycle

Trusted in-process code supplies eligibility through `IssueEligible`. It verifies
the member and resource before calling Gosung. The store has no member-facing
issuance interface. Earned-credit accounting and Mission Contracts remain the
responsibility of Melong and Samaya, respectively.

A grant is bound to the member, resource, and policy-local date. Issuance is
idempotent for that binding. A second resource for the same member and date is
denied. A new date requires fresh eligibility and explicit redemption.

| Grant state | Session state | Transition |
| --- | --- | --- |
| `issued` | `none` | Trusted issuance records eligibility without starting the timer. |
| `redeemed` | `active` | Explicit redemption before cutoff starts the session immediately. |
| `expired` | `none` | The local day ends before redemption. |
| `redeemed` | `expired` | The session reaches either deadline or the local day ends. |
| `redeemed` | `forfeited` | The member terminates the session, a clock or service safety fault occurs, or migration finds an unverifiable active session. |

An active redemption retry returns the original redemption instant and deadline.
Admission requires a matching grant, authenticated member, and requested
resource, with time remaining on the same local date. `Status` reports the
remaining duration without issuing or redeeming a grant. Expiry is evaluated
when the matching record is accessed. Disconnecting has no state transition.
Reconnecting uses the same admission check and the original deadline. Expiry and
forfeiture are terminal, and repeated termination preserves the terminal state.

Both stores use the same lifecycle and policy code. `lifecycle.New` provides a
deterministic in-memory store with trusted time inputs. `lifecycle.OpenSQLite`
provides the durable store with native clock sampling. Durable issuance,
redemption, status, admission, and termination take no timestamp argument.
`OpenSQLiteWithClock` accepts a trusted in-process source for deterministic tests.
These lower-level APIs are for core implementation and tests. Unix request
handlers use the gated methods of `lifecycle.Service`. The authenticated
administrator socket mediates trusted administrative operations. `Inspect` is a diagnostic snapshot with zero
remaining authorization time.

## Service safety interlock

### Service and durable states

| Service state | Behavior |
| --- | --- |
| `LOCKED` | Default startup state. Denies issuance, redemption, admission, and authorization-bearing status. Trusted callers can run diagnostics and request recovery. |
| `READY` | Permits normal lifecycle operations while the service holds exclusive ownership and the verified clock and durable interlock remain valid. |
| `DRAINING` | Denies new authorization and permits scoped termination and diagnostics during shutdown. A successfully shut down handle stays retired in this state. A shutdown failure moves the handle to `LOCKED`. |

| SQLite marker | Meaning |
| --- | --- |
| `UNINITIALIZED` | Explicit trusted initialization is required. A clock baseline alone cannot initialize the service. |
| `CLEAN` | The previous service verified shutdown and certified quiescence. Startup must still verify the clock and reconcile rewards. |
| `RUNNING` | The owning instance has claimed startup or is serving. Every authorization transaction checks the verified running marker committed by that instance. A replacement must qualify the previous epoch for recovery before authorizing. |
| `FAULTED` | Trusted recovery is required across restarts. |

`OpenService` opens an existing database. `CreateService` explicitly provisions
a new database and returns a locked handle. A missing production database or
missing, invalid, or inconsistent marker denies access. The service has no
automatic way to recreate that state. When `OpenService` returns a locked
handle and an error, the caller owns the handle and can diagnose or recover
under the same exclusive ownership. A nil handle indicates that storage or
ownership could not be opened.

### Exclusive Linux ownership

Use one database in a dedicated directory on a local Linux filesystem that
supports SQLite rollback journaling, durable file and directory sync, POSIX
byte-range locks, and advisory `flock`. The directory must belong to the
service UID and must exclude group and other writers. The database must be a
private, singly linked regular file owned by the service UID. Provisioning
creates it with mode `0600`. Use stable, trusted ancestor paths and a single
database path for the journal. Keep the database and its directory protected
from replacement, renames, untrusted writers, and independent SQLite users
throughout service operation. Advisory locking requires all service instances
to follow this protocol.

Gosung takes a nonblocking exclusive `flock` on the directory inode before
opening or provisioning SQLite, then takes a second exclusive `flock` on the
database inode before inspecting persistent state. The directory lock
serializes creation and the database lock also guards against inode aliases.
These locks are independent of SQLite's POSIX transaction locks. Gosung holds
both file descriptors until the store closes. The kernel releases the locks
after process exit. The SQLite marker remains in place.

### Durable security-operation evidence

The Linux service keeps a bounded record at `<db>.evidence` and its sequence
and digest at `<db>.evidence-head`. It uses `<db>.evidence-next` while
publishing. These names are reserved in the protected database directory.
Only the service UID can read or write these private files. The service
holds the directory and database locks while using them. Records bind a
random installation ID, policy, service epoch, operation sequence and
predecessor digest. An available verified service checkpoint also identifies
its SQLite safety event and boot.

Gosung syncs and renames the record before syncing and renaming the head.
It syncs the directory after each rename. Both must agree, including when
opening an existing database. An abandoned staging file, a missing member
of the pair or a mismatched head denies startup without falling back to
an older record. A SQLite enrollment mark and the installation ID in its
policy row detect a removed pair or a pair copied from a different
installation. The policy row also prevents an older binary from opening
the enrolled database. Existing databases enroll under the same ownership
and integrity checks. A legacy `CLEAN` marker with no verified evidence checkpoint needs
trusted recovery before it can serve.

The service durably records an intent before database validation, clock
sampling, authorization or other fault-capable operations. Failure to
record intent prevents that operation from running. The service records
clock faults in the evidence before attempting their SQLite transaction.
Other observed security failures lock the service and attempt both evidence
and SQLite writes. If fault recording fails, a previously durable intent
still describes an unresolved interval. Successful results require a
committed primary operation, verified ownership and a synced evidence
outcome. Ordinary diagnostic or startup operations carry any unresolved
predecessor forward. Trusted recovery can clear it after the existing
recovery transaction succeeds and its evidence outcome is durable. Settled
operations also carry a receipt derived from the committed SQLite file header.
It detects a stale evidence pair whose SQLite version has advanced. The
receipt uses the existing rollback-journal change counter and adds no SQLite
write or schema change.

This is a record of the current disposition, an outstanding predecessor
and the most recent linked clearance. SQLite remains the durable audit
history and source of grant consumption. Unresolved evidence or a recorded
fault still requires trusted clearance. Invalid or missing evidence requires
trusted offline investigation. Recreating files from a stale copy can erase
evidence of a fault.

The protocol assumes the filesystem and device honor successful sync and
preserve atomic renames across a crash. The evidence and SQLite writes use
separate commit boundaries on the same local storage. Physical device loss,
coherent rollback of all applicable local evidence and compromised trusted
writers fall outside this assurance. The bounded record is not a backup
or a hardware freshness anchor. The watchdog and resource adapter retain
their existing independent enforcement. Their own fault-observation
protocol is outside this service milestone.

### Startup and unsafe termination

Startup validates the database and schema under exclusive ownership and checks
the singleton marker against its latest service audit event. For a `CLEAN`
restart with a matching settled evidence checkpoint and no unresolved
predecessor, a short transaction reserves startup by committing a `RUNNING`
marker with a `startup_pending` event before observing the clock. This
consumes the previous clean shutdown before a clock fault could be detected
and then lost. If the reservation cannot commit, startup stops before
sampling the clock or making an authorization decision. After reservation,
Gosung verifies the clock and previous boot identity, reconciles elapsed and
wall-clock expiry, commits a verified `RUNNING` marker and settles its
evidence. Only then does the in-process service become `READY`. A clean
restart on the same boot can resume still-valid durable sessions with their
original deadlines.

#### Verified same-boot interruption recovery

A replacement starts `LOCKED`. It can recover a previous `RUNNING` epoch
when the settled evidence matches the verified safety event, authority epoch
and committed SQLite version, carries no pending shutdown or unresolved
operation or fault, and the original boot and clock baseline still validate.
Older evidence without these receipts cannot qualify an interrupted epoch.

Before starting new authorization the service must establish that earlier
authorization and workloads are unusable. The stock daemon qualifies only
when protected state and audit exclude prior resource enrollment and reward
redemption. For other cases, trusted hosting code can supply an
`InterruptionVerifier` to `OpenServiceWithRecovery`. It must certify
invalidation for the identified installation and prior epoch and account for
unresolved faults in independent enforcement. The current IPC server is not
a verifier for a previous process. Expired leases and stale-generation denial
are separate enforcement mechanisms. The Chrome supervisor does not yet
provide complete native recovery proof. The optional Chrome inventory and
verifier below implement the trusted adapter boundary for one resource.

With proof established, the service rechecks the primary version, marker and
original clock. One SQLite transaction forfeits interrupted active rewards,
reconciles expired eligibility and commits a new verified `RUNNING` marker.
The audit contains a `recovered` event immediately after the previous verified
`RUNNING` event. Trusted administrator recovery first records or observes
`FAULTED`. The operation keeps original deadlines, terminal records,
enrollments and consumed keys. A fresh service generation becomes active only
after the outcome is durable.

A crash during an armed recovery can leave a pending intent or a mismatched
record and head. Neither permits a subsequent automatic activation. A crash
after a fully settled outcome can be reconciled again without repeating
forfeiture. SQLite can wait for a transient lock holder within its existing
busy timeout. An uncertain storage or commit result remains locked.

When automatic recovery cannot qualify a valid `RUNNING` marker, the legacy
lockdown path still forfeits active rewards when SQLite permits. Opening
without a trusted boot synchronizer retains the previous changed-boot
lockdown behavior.

#### Verified cross-boot recovery

The Linux daemon uses `OpenServiceWithBootRecovery` with the installed
`systemd-timesyncd` provider. A qualified `CLEAN` or `RUNNING` predecessor
can recover after a boot change. The protected evidence, ownership, SQLite
receipt and prior clock history must still agree. An older `CLEAN` checkpoint
with no previous authority epoch can qualify only when protected history
excludes any prior resource enrollment or redemption.

Before the daemon listens for local requests it waits, if necessary, for
two operating-system observations. It reads a current-boot initial
synchronization record from the local system journal via
`/usr/bin/journalctl`, checking the trusted boot, service unit, executable
and transport fields. It also checks Linux synchronization status through
a read-only `adjtimex` query. Projecting the journal's corrected wall
timestamp along its same-boot `CLOCK_BOOTTIME` timestamp gives a reference
that a plausible local wall timestamp or synchronization flag alone cannot
provide. The current wall clock and the reference must agree within the
existing inclusive ±2 s tolerance, and neither can roll back beyond that
tolerance relative to protected historical time. Setup pauses within a
seven-second buffer around policy midnight or cutoff while the calendar
decision is uncertain. No pre-synchronization wall sample can start a reward.

Missing or temporarily unreadable synchronization evidence keeps Gosung
locked and retrying without an administrator request. A settled synchronization
wait retains the prior primary receipt and clock baseline. Cancellable
readiness polls back off from one to ten seconds. A coherent reference that
contradicts the current wall clock or protected history triggers lockdown.
An unresolved intent, bad storage or recorded fault still bars recovery.

The workload verifier contract applies across boots. A new boot or expired
permit cannot prove that old publishers, remote workloads or restarted
containers are fenced. The stock daemon still requires history that rules
out earlier enrollment and redemption. For a qualified interruption, a final
transaction rechecks the original state and time, forfeits active rewards,
reconciles expiry, records the new suspend-aware baseline and commits a new
`RUNNING` marker. The new authority is usable only after evidence settlement.
Old boot elapsed readings and deadlines retain their original origin.

This provider assumes a trusted local kernel, system journal, installed
timesyncd service and time source. Timesyncd uses SNTP. Its journal records
do not authenticate an upstream server or protect against a compromised
host or time network. A provider without the expected boot-scoped journal
record, or a service without read access to it, leaves the daemon waiting.
Later native acceptance must verify synchronization and workload proof across
an actual reboot. Backup restoration and supervisor deployment are separate
work.

#### Protected Chrome run inventory

Trusted hosting code can obtain a run binding through `Service.BindWorkload`
after explicit redemption on a service with one enrolled resource covering
its redemption history. The binding identifies the installation, authority
epoch, boot, `RUNNING` checkpoint, member, policy day, enrollment, immutable
redemption fingerprint and current lease generation. It carries no lease or
admission rights. Gosung derives the binding and the recovery challenge from
protected state before sending either on its private supervisor channel.

The local Chrome adapter keeps one protected run slot per inventory. The
supervisor explicitly provisions a fresh inventory in its own private
directory with protected ancestors. A file-synced reservation and atomic
rename followed by directory sync precede the workload creation callback.
The Docker trial uses the opaque run ID to derive its unit, slice, Docker
name and label, and records the full immutable container ID. The native
supervisor uses the run ID for a dedicated kernel cgroup and records its
boot-scoped inode before creating a process.
Interrupted publication, missing records, conflicting identities and busy
ownership retain denial. A verified prior run can be replaced only by a
binding from a later service authority. Keep the directory outside workload
and member mounts and protect it from replacement by other users.

`ChromeQuiescenceVerifier` durably fences further inventory launches for the
prior epoch. It requires an independent trusted supervisor to settle pending
creation, permanently fence old publishers and permits, close browser and
broker admission and network paths, and resolve independent fault evidence.
It separately checks the local Docker daemon for absence by reserved name,
label and recorded full ID, including stopped containers, and verifies that
the dedicated supervisor unit and workload slice have no remaining processes.
Missing or inconsistent evidence, an unresolved independent fault or an
unavailable runtime check retains lockdown. The verifier uses read-only
runtime queries. The hosting supervisor owns any needed scoped cleanup.

The default daemon retains its enrolled recovery restriction. Native
supervision is an explicitly configured Linux AMD64 path for a fresh test
enrollment, pending live host acceptance.

## Architectural boundaries

### Mandatory architectural invariant: Headless and deployment independence

Local and remote deployments share the Gosung policy engine, protected
authorization lifecycle, watchdog and recovery checks. The independent
system service and headless Chrome workload operate without XFCE, X11,
Wayland, a graphical login, a local browser viewer, a kiosk or Tögal. A
trusted deployment adapter can supply local login, logout and lock events.
The optional kiosk and any remote Tögal client use the same Gosung
authorization and enforcement boundary. Client disconnection, frontend
failure and kiosk termination leave that boundary in place. The native
supervisor and its proof endpoint depend on local kernel identities and
protected state independently of client location. Remote authentication and
distributed transport are separate integrations.

### Native Chrome supervisor

With `gosung -chrome-supervisor-dir /path/to/private/runtime`, a non-root
daemon asks the independent supervisor to reserve one run per service epoch.
The trusted adapter can redeem with `gosung-chrome adapter -op redeem`
and the configured non-root `-server-uid`. After explicit redemption, the
administrator requests
`gosungctl launch-workload MEMBER RESOURCE YYYY-MM-DD`. An exact duplicate
returns the same run ID and reports whether a scoped process was confirmed.
Gosung and the supervisor authenticate each other's Unix peer UID. Neither
the member nor an adapter can supply the scope binding or quiescence proof.
Legacy unbound leases and adapter admission are disabled in this mode.

The reserved run pins the first and every later watchdog lease to the
enrollment, member, redemption fingerprint, service generation, run and
boot. The five-second maximum lease and two-second renewal still apply.
Revocation commits in Gosung before the supervisor closes the gate. The
private gate also closes on pipe loss, invalid updates or elapsed/wall
expiry, including suspend. The service manager independently observes loss
of supervisor progress at its watchdog interval.

For the first native scope, headless Chrome has an exclusive disposable
profile assigned to one member, private mounts and network namespace, a
kernel socket restriction and no viewer connection. It starts in its reserved
cgroup with a pinned pidfd. Once access is terminal, the supervisor may allow at most five
seconds for contained profile shutdown. It then kills only the confirmed
cgroup and checks recursive emptiness. A restart retires the prior run
before accepting requests, and unresolved publisher faults, unknown
termination or missing inventory block proof. The same profile can be
reused by a later authorized epoch after verified cleanup. Supervisor
startup and the Gosung recovery call require live Linux acceptance before
this path is used for member workloads.

### Shutdown and trusted recovery

Shutdown serializes with in-flight authorization decisions before entering
`DRAINING` and records that quiescence is pending. It then requires an
`AuthorizationQuiescer` to establish that all outstanding authorizations
are unusable. After successful quiescence the service reconciles durable
session expiry, validates the clock and interlock, commits `CLEAN` and
settles the corresponding evidence. Recording `CLEAN`
preserves valid reward entitlements for a later same-boot start. Failure to
establish quiescence, a detected fault, or an uncertain storage operation
prevents clean shutdown. `Close` releases ownership without certifying
shutdown and leaves a running marker unsafe. The Unix server closes
connections and waits for handlers to finish publication before the service
enters `DRAINING`. Expiry bounds when a lease can authorize use. Confirmed
workload quiescence requires independent evidence before `CLEAN`.

A security-relevant storage error denies the request and latches the service
in `LOCKED`. Gosung attempts to record a service fault and forfeit active
rewards. If that transaction also fails, the already durable running marker
protects the next opener. Later storage success alone cannot re-enable
authorization or record `CLEAN`.

Trusted in-process administration calls `Service.Recover` after verifying
the host clock. Recovery requires ownership, validates SQLite and reward
consistency, samples the clock, and conservatively forfeits outstanding active
rewards. It retains daily consumption, terminal sessions, and valid unredeemed
grants. A healthy clock baseline is checked and retained. The existing
trusted clock recovery rules apply to a missing or faulted baseline,
including the need for a new explicit call if recovery itself discovers a
clock fault. The recovery audit, any new clock baseline, the verified
`RUNNING` marker and the evidence outcome commit before the service becomes
`READY`. A failed or interrupted recovery leaves an unsafe marker and
requires another trusted recovery attempt. An administrator cannot recover
a missing or invalid marker through this API.

## Protected Linux IPC

`gosung` serves `/run/gosung/admin.sock` and `/run/gosung/access.sock`.
It opens an existing database by default. Its `-provision` flag explicitly
creates a new database that starts locked. Flags `-db`, `-policy`, and
`-access-gid` select the state file, policy YAML, and numeric access group.
`-socket-dir` supplies an alternate protected directory, such as in tests.

The runtime directory must already exist, belong to the daemon UID, and
grant the configured group search permission. Mode `0750` is suitable.
Use protected ancestors and separate runtime and database directories.
The runtime directory lock prevents competing listeners from replacing
one another's paths. The daemon sets socket ownership and permissions
before publishing each pathname. It reclaims a stale socket only when
its metadata matches and a local connection confirms it is no longer
listening.

| Socket | Mode | Kernel identity check |
| --- | --- | --- |
| `admin.sock` | `0600` | Only UID 0, typically a sudo-launched `gosungctl`. |
| `access.sock` | `0660` | The non-root UID must match the adapter bound to the requested resource. The access group controls filesystem reachability. |

Both endpoints obtain the connecting UID using Linux `SO_PEERCRED`.
`gosungctl` also verifies the daemon's kernel UID before sending a request.
It expects UID 0 by default. Use its `-server-uid` option when the daemon
runs as a dedicated non-root UID. The audit records the verified UID of the
connecting administrator. A sudo-launched process presents UID 0. Individual
sudo caller attribution belongs in the system's sudo logs.

### JSON v1

Each connection carries one UTF-8 JSON request object terminated by LF, then
one LF-terminated response. The server closes the connection after the exchange.
Each frame has a 4,096-byte limit including LF. Connections have a
five-second server deadline, with separate limits of eight administrator
and sixteen access connections. The watchdog's client timeout is at most the
renewal interval. A request that expires before dispatch cannot mutate
state. A durable transaction that already started can finish after the
client's deadline. Check status or retry the same operation when the response
is unavailable.

All requests require the exact fields `version` (integer `1`) and `op`.
The table lists the additional required fields. Field names are case-sensitive.
Unknown and duplicate fields, null values, invalid types, and unsupported
versions or operations are rejected. A `day` value is the policy-local
grant key in `YYYY-MM-DD` form. Gosung samples authorization time internally.
Member identifiers are limited to 128 UTF-8 bytes. Resource identifiers use
up to 128 ASCII letters, digits, periods, underscores, colons, or hyphens,
beginning with a letter or digit.

| Socket | Operation | Additional request fields | Success payload |
| --- | --- | --- | --- |
| Admin | `service_status` | None | `service` |
| Admin | `initialize`, `recover` | None | None |
| Admin | `issue_simulated` | `member`, `resource` | `grant` |
| Admin | `enroll_resource` | `resource`, `adapter_uid`, `watchdog_uid` | `resource` |
| Admin | `inspect_resource` | `resource` | `resource` |
| Admin | `revoke_session` | `member`, `resource`, `day` | `session` |
| Access | `redeem`, `session_status`, `terminate` | `member`, `resource`, `day` | `session` |
| Access | `admit` | `member`, `resource`, `day` | `admitted` boolean |
| Access, watchdog only | `acquire_lease` | `member`, `resource`, `day`, `nonce` | `lease` |
| Access, watchdog only | `renew_lease` | `member`, `resource`, `day`, `nonce`, `generation`, `session` | `lease` |

A response contains `version` and `ok` with the indicated success payload or
an `error` code. Session responses use UTC timestamps and `remaining_ns`.
A trusted adapter authenticates its member before sending the member identifier.
The server verifies the adapter's resource binding and the grant scope inside
the same gated transaction. The adapter responses retain their lifecycle
meaning. Enforcement requires a validated `lease` payload through the
watchdog's dedicated channel.

### Registry and administrator commands

Resources are enrolled explicitly with distinct non-root adapter and watchdog
UIDs. Both must differ from the daemon UID. A UID can serve only one of those
roles across the registry. A resource
has one immutable binding, and repeating the same enrollment is idempotent.
Each enrollment commits with its audit row. Unknown resources are denied.
Only the enrolled watchdog UID can acquire or renew a lease for the resource.

Use `sudo gosungctl` with one of the following commands. Check the host clock
before initialization or recovery. After any external access, also verify
that outstanding workloads are contained before recovering authorization.

| Command | Action |
| --- | --- |
| `status` | Show in-process state, durable marker, and clock fault status. |
| `initialize` | Initialize an uninitialized service. |
| `recover` | Require trusted recovery after a fault or unsafe run. |
| `enroll RESOURCE ADAPTER_UID WATCHDOG_UID` | Enroll a resource and its Unix identity bindings. |
| `resource RESOURCE` | Inspect one enrollment. |
| `issue-simulated MEMBER RESOURCE` | Issue simulated eligibility for an enrolled resource. |
| `revoke MEMBER RESOURCE YYYY-MM-DD` | Forfeit an active session or confirm a terminal session. |

Initialization, recovery, simulation, enrollment, and revocation have
durable administrator audit events. Simulation uses its own operation and
audit kind. It has no Samaya integration. Revocation preserves the original
deadline and consumed daily key and can safely remove access while locked.
Access operations in `LOCKED` or `DRAINING` deny authorization.

## Watchdog leases and failure containment

### Lease protocol

The Linux daemon defaults to a maximum lease duration of five seconds and a
renewal interval of two seconds. Its `-lease-duration` flag accepts 100 ms to
5 s and `-lease-renewal` accepts 50 ms to 2 s. The interval must be shorter
than the configured duration. A lease near the end of a session can be shorter
than either setting. Timing is trusted daemon configuration.

Only a watchdog authenticated through `SO_PEERCRED` can acquire or renew a
lease for its enrolled resource. An adapter binds and redeems the member's
grant first. Each lease decision checks the durable running marker, clock,
registry, exact grant scope, original deadlines, and current session state
inside the service boundary. Revocation denies subsequent renewals. A
previously issued lease can remain usable until the watchdog receives denial
or its local expiry is reached.

The response binds the member, resource, policy day, immutable session
fingerprint, watchdog UID, Linux boot ID, service generation, and request
nonce. It gives the trusted issuance and expiration instants in elapsed
nanoseconds since boot, both original session deadlines, and the renewal
interval. The service starts a fresh random generation each time it reaches
`READY`, including after recovery. The watchdog pins the first accepted
generation and session and includes both in every renewal. Starting a new
generation requires fresh trusted resource-side setup.

A watchdog generates a fresh random 128-bit nonce for a single request on a
single authenticated connection. A reply must match the outstanding nonce,
scope, session and generation. Its issuance sample must fall within the local
observation interval for the exchange. The watchdog starts counting the lease
lifetime from the earliest trusted elapsed sample before sending the request,
so request time and response latency consume the lease budget. The gate
rejects expired, mismatched and out-of-order permits, and accepts each renewal
only while the previous local permit is still usable.

### Independent resource gate

Run `gosung-watchdog` under the enrolled non-root watchdog UID. The trusted
resource supervisor supplies `-member`, `-resource`, `-day`, and the
dedicated anonymous pipe write descriptor through `-enforcement-fd`. Use
`-server-uid` for a non-root daemon and `-socket-dir` for an alternate protected
runtime directory. The watchdog has no database dependency or access path.
It authenticates the daemon on every exchange. The daemon database and
directory must remain inaccessible to the watchdog and the adapter identities.

The supervisor runs the resource-side `watchdog.Gate` independently and owns
the sole read side of the pipe. It must start with access disabled, use
`Allowed` to check operations, and handle `Done` by revoking running work.
It passes the only write end to the watchdog and closes any supervisor copies.
The private inherited descriptor authenticates the watchdog to the gate.
Keep the reader, writer, and both Linux time domains within the trusted
host boundary. The watchdog and gate require the same boot and compatible
`CLOCK_BOOTTIME` readings. The private channel assumes the integrity of its
enrolled watchdog writer.

Both processes have independent absolute `CLOCK_BOOTTIME` alarms, including
time spent suspended. A realtime alarm protects the original wall deadline
and reports discontinuous wall-clock changes. The watchdog uses a separate
request worker, so a blocked Unix exchange cannot delay its local expiry.
The gate detects EOF on watchdog exit and independently expires permits if
the watchdog stops responding. Denial, an invalid reply, clock fault, expired
permit or closed channel makes the gate terminal. A restarted watchdog needs
a fresh pipe and gate from the trusted supervisor.

These mechanisms provide a revocation signal and an authorization check to
the resource owner. The resource integration must honor both. Phase 4B.3's
synthetic resource depends on its supervisor to handle revocation. The
disposable Chrome integration adds a systemd-managed supervisor deadline and
kernel cgroup cleanup. The enrolled writer and host enforcement facilities
remain within the trusted boundary.

### Shutdown interlock

The server tracks possible publication of both a legacy positive access
response and a lease. Draining stops new requests and waits for socket
handlers. A lease expiry, a revoked session, and a closed pipe can stop
authorization. A real workload's termination requires separate evidence.
The current server has no trusted workload completion channel. After any
possible positive publication it refuses to commit `CLEAN`, preserves the
unsafe state, and requires trusted recovery. A run with no positive
publication may complete the existing clean shutdown checks.

## Isolated Chrome/Selkies experiment

### Authorization and isolation

The harness creates one cold container from an already-cached Chrome image
selected by full image ID. It uses a private network namespace with only
loopback, a private PID namespace, no published ports, a tmpfs browser
profile, bounded CPU, memory and PID usage, and Docker restart disabled.
Its only host bind mount is the disposable root-owned launch channel.
The harness creates a unique resource ID, creates a separate SQLite database,
and reserves distinct unused non-root UIDs and a non-root GID without creating
host accounts. The daemon, administrator, and scoped container supervisor run
as root in this experiment.

The supervisor serves HTTPS on an ephemeral IPv4 loopback port. The test
client trusts the disposable certificate and authenticates with one random
credential for the fixed Member. The request cannot select a different Member,
resource or reward day. The supervisor strips this credential before
forwarding. It rejects foreign authorities and origins and only accepts
redemption through an authenticated POST to `/_gosung/redeem` with the header
`X-Gosung-Redeem: 1`. The adapter uses its enrolled UID over the protected
access socket to redeem and to check admission. The watchdog uses its own UID
and the private inherited pipe. The container starts Chrome only after the
resource-side gate accepts a current lease. Each proxied HTTP or WebSocket
request requires both adapter admission and a live gate, with a second gate
check after the admission exchange.

The backend connection is created in the pinned private network namespace
and connects to its own loopback port 3000. The supervisor verifies that the
inspected container PID belongs to the per-run cgroup. The host and other
containers have no backend network route. The one-use FIFO is unlinked before
launch. A later restart of that Docker container finds no launch token.
Concurrent redemption retries and refreshes retain the durable original
deadline.

For the joined Tögal media trial, use the matching staged combined launcher
and harness with the pinned WebSocket image. That variant uses the reviewed
Voice bridge and firewall guard, a read-only synthetic materials mount and
a disposable download mount. Tögal authenticates to the supervisor and
checks for an active session before forwarding Selkies status, mode-switch
and stream requests. The same adapter admission and independent lease gate
apply to all three. The pinned trial disables dual mode. See the joined
trial procedure in the [Tögal broker documentation](../../togal/docs/chrome-broker.md).

### Cutoff and fault containment

The supervisor closes all frontend sockets, including upgraded WebSockets,
when the gate denies use. It writes to the dedicated cgroup v2 `cgroup.kill`
file and waits for emptiness. This covers Chrome, Selkies and their
descendants with no Docker API call on the termination path.

The supervisor runs in a separate transient systemd unit, outside the workload
cgroup. It validates the unit's main PID, notification policy, watchdog
configuration, and exact scoped cleanup command before it can activate the
workload. The unit requires a heartbeat from the supervisor and has
`Restart=no` and `WatchdogSignal=SIGKILL`. If the supervisor dies or stops
responding, systemd PID 1 runs the same scoped cgroup cleanup from
`ExecStopPost`. The one-second watchdog is a supervisor failure detector.
The harness also gives the transient unit a 100-second maximum runtime.
Normal expiry uses the original lease and session deadlines. Observed stream
closure, cgroup emptiness and Docker exit are separate observations, and
scheduling and kernel cleanup can add latency.

The trusted boundary includes the Linux kernel, native clocks, PID 1, the
root launcher, the enrolled watchdog and the pinned image. A privileged
operator can change container networking or cgroup membership. The experiment
does not defend against compromised host administration, PID 1 failure,
uninterruptible tasks, or a compromised enrolled process. The controller
still records an unsafe shutdown after publishing external authorization.
The harness observes the cgroup and container independently before exercising
trusted recovery. It does not feed a client acknowledgment into the durable
interlock or certify `CLEAN` based on a lease deadline.

### Native test procedure

Run on a Linux host with systemd, Docker using the systemd cgroup v2 driver,
the cached `lscr.io/linuxserver/chrome:latest` image, Python 3 and OpenSSL,
and authorized native sudo. The harness uses no Compose project, browser
profile, published backend port, image pull or external network. It validates
each new container before starting it and checks the existing container and
host browser and Teleport process baselines after cleanup.

```sh
export PATH="/workspaces/linkport-monitor/.go-toolchain/bin:$PATH"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1
export GOFLAGS=-mod=vendor GOMAXPROCS=2
build_dir=$(mktemp -d)
go build -o "$build_dir/" ./cmd/gosung ./cmd/gosungctl \
  ./cmd/gosung-watchdog ./cmd/gosung-chrome
go test -c -o "$build_dir/phase5-controller" ./integration
sudo -n /usr/bin/python3 integration/selkies_live.py --binary-dir "$build_dir"
rm -f -- "$build_dir/gosung" "$build_dir/gosungctl" "$build_dir/gosung-watchdog" \
  "$build_dir/gosung-chrome" "$build_dir/phase5-controller"
rmdir -- "$build_dir"
```

Pass scenario names after the binary directory to select individual runs.
Use `--help` to list them. The diagnostic results are emitted as JSON lines.
Each completed run removes its unit, slice, container and private files. If
cleanup fails, the harness reports the retained private directory. For an
abruptly terminated launcher, confirm the exact disposable label
`gosung.phase5=<run-id>` and full container ID before stopping only
`gosungchrome<run-id>.service` and removing that container. Verify that
its workload cgroup is empty and its HTTPS listener is gone, then stop the
matching `gosungchrome<run-id>.slice`. Before
terminating a remaining test controller, verify its executable and the
disposable database path through `/proc`. Remove only that run's private
files after cleanup. Never reuse its profile or database for a new run.

The expiry trials use a test-only controller with a constant wall-clock
offset to place the approved policy cutoff about 30 seconds ahead. Its native
`CLOCK_BOOTTIME` remains unchanged. The browser supervisor and watchdog still
sample both native clocks. The standard trial uses the production five-second
lease and two-second renewal settings. Other fault trials use shortened leases
with a native-clock controller. None of these experiments changes host time,
suspends or reboots the host, or tests live Tögal integration.

The automated probe authenticates over TLS, negotiates a real WebSocket and
looks for encoded video before testing cutoff. It checks denied reconnection,
kernel cgroup emptiness, Docker exit with PID zero, and whether a replayed
container start can launch Chrome. The fault scenarios use real `SIGKILL`
and `SIGSTOP` on disposable processes. The harness verifies the terminal
session and the daily consumption after trusted recovery. It does not measure
human interactions with the streamed browser.

## Durable clock security

### Trusted clock and cumulative tolerance

The durable clock core requires a trusted first baseline before it can grant
access. `Service.Recover` initializes the clock under the service interlock.
`RecoverClock` is the lower-level clock operation. A baseline records a realtime
instant, a Linux boot identifier, and a bracket of `CLOCK_BOOTTIME` readings.
The host timezone and the configured policy timezone are independent.

The Linux provider reads and validates the contents of
`/proc/sys/kernel/random/boot_id`. In a single native call it reads
`CLOCK_BOOTTIME`, then `CLOCK_REALTIME`, then `CLOCK_BOOTTIME` again. A
bracket may span up to one millisecond. The provider retries up to three
attempts when scheduling or suspend makes the bracket too wide. Source errors,
malformed values, and exhausted retries fail closed.

For each validated observation, Gosung compares the observed wall time with
the baseline wall time plus the difference between the two bracket midpoints.
A deviation of exactly two seconds in either direction is allowed. A greater
deviation triggers lockdown. The midpoint estimate has up to half a bracket
of uncertainty per observation, or about one millisecond across the two
observations. The two-second prototype allowance still needs extended
validation under real-world NTP synchronization.

Gosung keeps the baseline fixed and persists the latest valid elapsed
observation separately. Decreasing or otherwise inconsistent observations
trigger lockdown. It also retains the highest validated wall time since
initialization or recovery so that a tolerated rollback cannot regain
reported time or reopen a cutoff, deadline, or day boundary already observed
within that baseline.

### Wall and elapsed deadlines

Redemption stores the original wall deadline and an immutable elapsed deadline
bound to the current boot. The elapsed deadline is the earlier endpoint of
the redemption bracket plus the original wall-time allowance. Access checks
use the later endpoint of the current bracket. These choices can shorten a
reward by the sampling uncertainty and prevent the bracket from adding time.
A very short allowance can run out within the bracket, in which case
redemption is denied without consuming the grant.

An active reward expires at either deadline or when its policy-local day
ends. Forward wall movement can shorten access. Backward wall movement cannot
increase remaining time. `CLOCK_BOOTTIME` includes suspended time. After a
normal resume, the next request reconciles deadlines against the elapsed
suspension before granting access.

### Lockdown and recovery

A fault immediately denies authorization. The same SQLite transaction records
lockdown, permanently forfeits all active sessions, and appends their audit
events. The forfeited rows retain their original deadlines and consumed daily
keys. Unredeemed grants retain their original dates and timestamps. Lockdown
denies issuance, redemption, admission, and authorization-bearing status.
`ClockStatus` reports clock state and `Inspect` reports persisted grant
state with zero remaining time. A scoped termination retry can retrieve a
terminal session during durable lockdown.

A different boot identifier triggers durable clock lockdown and forfeiture,
even when the new boot's wall time looks correct. A committed clock fault
survives service restart, clock correction, and further reboots. Recovered
access still requires ordinary grant checks, including the original
policy-local day and cutoff.

## SQLite storage

Explicit provisioning initializes schema version 5, the policy metadata, and
the initial clock and service state in one transaction. An existing file
must have a supported `PRAGMA user_version`, matching schema definitions,
and the configured policy identity. Opening runs SQLite integrity and
foreign key checks. Initialization failures may leave the newly created file
for inspection.

The policy identity includes the configured timezone name, reward duration,
and cutoff. Opening with a different timezone name is rejected, including an
equivalent alias. Gosung checks a grant's stored local day, day boundary, and
deadline against the policy. Keep the available IANA timezone data stable for
a database, since Go's rules can change independently of the policy identity.

- The member and policy-local date form the primary key. The same daily key
  covers all resources. Grant identity, issuance time, and day boundary are
  immutable. Redemption also makes the redemption instant, original wall
  deadline, boot identifier, and elapsed deadline immutable.
- Strict tables, checks, foreign keys, and triggers enforce record shape and
  forward-only transitions. Timestamps use signed Unix seconds and nanoseconds
  in an ordered binary representation. Durable snapshots report UTC instants.
- A clock-sensitive transaction starts with `BEGIN IMMEDIATE`. It acquires the
  SQLite writer lock before sampling so independent connections observe clock
  and grant transitions in the same order. A decision becomes available after
  commit. Advancing observations persist their high-water state to detect
  reordering across connections and restart. An identical observation skips
  the write, and diagnostic reads leave the state unchanged.

Each open store uses one connection at a time with a private page cache.
Gosung requires `DELETE` rollback-journal mode and `synchronous=EXTRA`.
SQLite waits up to five seconds per busy wait. The driver applies the busy
timeout, foreign keys, check enforcement, recursive triggers, and synchronous
mode to each connection. Opening verifies those settings. Transactions check
journal mode, schema version, schema change counter, and policy identity.

### Protected recovery copies

Gosung keeps two alternating SQLite backup images alongside the primary in
the protected state directory. After a change to the grant, administrator,
clock-baseline, service or storage-recovery audit, it uses SQLite's online
backup API to make a consistent image. It checks SQLite integrity, the
exact schema, the installation and policy binding, the registry, the
safety marker and grant history before syncing and publishing the image.
The protected record and head identify the eligible image by generation,
slot and SHA-256 digest. A clock-sample-only update advances the protected
clock tail and primary receipt without copying the database. The previous
image remains on disk during rotation. It cannot substitute for the
image referenced by the current evidence.

Under exclusive ownership, a missing, truncated or SQLite-reported corrupt
primary can be restored from its exact, validated image. Gosung copies the
image to a synced staging file, retains the first damaged primary and
rollback journal for diagnosis, and publishes the replacement by atomic
rename and directory sync. It rechecks the trusted historical clock tail
and records the physical restore in SQLite. It then uses the existing
same-boot or cross-boot interruption path to establish time and workload
quiescence and forfeit active rewards. The durable `RUNNING` interlock and
matching settled evidence precede `READY`. Failed validation, newer faults
or unresolved evidence keep authorization closed. A crash after a settled
restore can resume through normal startup. A crash during the guarded
restore can require trusted repair.

When the only unknown result is a first redemption whose commit returned
a SQLite I/O error, Gosung can record the affected member and policy-local
day in the protected outcome. This requires completed clock and policy checks
and a known pre-redemption image. The service locks and the daemon reopens
via the normal recovery path. Before authorization can resume, the restore
records that date as unavailable across protected resources. It keeps the
original eligibility and audit for inspection without recording a successful
redemption. Other ambiguous operations remain locked. SQLite transaction
acquisition retries typed lock failures at most twice after the first
attempt. Uncertain commits are never retried in place.

Images are capped at 32 MiB each, with one extra staging image during
rotation. Restore uses a separate staging file and retains one damaged
primary and journal. Historical records remain durable, so an installation
that reaches the image size limit needs a trusted storage-capacity decision
before it can continue serving. Backups add synchronized I/O and validation
to history-changing operations. The primary, evidence pair and recovery
images share a filesystem and device. Recovery assumes correctly acknowledged
syncs and atomic same-directory renames. Device loss, coherent rollback
of the entire protected directory and compromised trusted writers are
outside the local recovery guarantee. Tests use disposable databases and
simulated boots. Native workload quiescence and physical storage or power-loss
recovery still need integrated verification.

### Migration and audit

Opening schema versions 1 through 4 validates the prior schema, policy, and
SQLite integrity before upgrading to version 5 in one transaction. The
version 4 upgrade adds storage-recovery audit and consumption fences.
An enrolled version 4 primary can carry its verified receipt through that
migration when the pre-migration receipt matches the protected head.
Leases and service generations remain volatile. The
version 3 upgrade adds empty registry and administrator audit tables
without changing the service marker, clocks, rewards, or prior audits.
A legacy resource needs explicit enrollment before adapter access.
Migrations from versions 1 and 2 preserve the earlier conservative
forfeiture rules for unverifiable active rewards and introduce an
`UNINITIALIZED` marker. Grant identity, daily uniqueness, original wall and
stored elapsed deadlines, terminal session states, unredeemed grants, clock
baselines and faults, and existing audit history are preserved. A failed
migration rolls back to the original version.

Lifecycle triggers append events for issuance, redemption, grant expiry,
session expiry, and forfeiture. Clock events record baseline migration,
initialization, faults, and recovery. Service events record the startup
reservation, verified start, trusted initialization or recovery, fault
transitions, and clean shutdown. The marker and its service event commit
together. Successful clock-validated service transitions include the wall
observation and boot identifier. Forfeitures based on an unsafe service
marker record their cause without estimating a clock timestamp. If the
SQLite clock-fault transaction fails, the independent evidence records the
fault reason or retains the previously synced pending intent. Repeated
reads of a committed fault leave the SQLite audit history intact.

### Verification limits and next milestone

The host kernel, clock sources, privileged administrator, trusted in-process
callers, policy, and local SQLite file and directory are within the trust
boundary. Restricted members must be kept away from those inputs and
recovery capability. The design assumes cooperating service instances,
trusted storage, and protection from privileged tampering and database
rollback. Clock decisions reflect observations taken inside transactions.

Tests use synthetic observations and temporary databases. The Linux provider
test reads the host clocks and boot identifier. Subprocess tests use
`SIGKILL` to verify kernel lock release and restart behavior after failed
clock persistence and an interrupted recovery commit. Separate isolated
controller, watchdog and workload subprocesses exercise `SIGKILL`,
`SIGSTOP`, and explicit session revocation with temporary sockets and
databases. Test logs report observed fault-to-termination timing with
shorter synthetic lease settings. Linux timers bound authorization validity.
Delivery and workload termination also depend on operating-system scheduling
and enforcement by the resource owner.

Physical power loss, hot-journal timing, physical storage failure, real host
suspend and reboot, extended NTP behavior, and network filesystems remain
unverified. The Chrome path is a local test with a disposable identity and
transient containment. Production authentication, deployment and Tögal
integration remain separate work.
