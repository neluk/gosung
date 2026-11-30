# Gosung service safety and grant lifecycle

Gosung is being developed as an independent security product. Neluk is its first
integration ecosystem. Gosung owns policy enforcement, durable grants and
sessions, clock integrity, the service safety interlock, and recovery. Gosung
will also own authorization leases and independent watchdog enforcement.
Togal, Samaya, Melong, and Tsok are independent components. The current Go
module has no dependency on those components, Teleport, Docker, Selkies, or a
browser interface. Preserve source provenance and existing third-party license
notices. Proprietary distribution rights still require a separate provenance
and licensing audit.

The executable runs the SQLite and YAML dependency smoke checks.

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
go test -cover ./...
go vet ./...
go run .
gofmt -l internal/policy internal/lifecycle internal/clock
git diff --check
```

The `gofmt` command should print no paths. For new files that are still untracked,
run `git diff --no-index --check /dev/null <path>` for each file. A clean check
prints no diagnostics. Git can return status 1 because the file differs from
`/dev/null`.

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
These lower-level APIs are for core implementation and tests. Future service
handlers must use the gated methods of `lifecycle.Service`. They must keep
`CreateService`, `Recover`, and other administrative methods on the trusted
hosting side of that boundary. `Inspect` is a diagnostic snapshot with zero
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
| `RUNNING` | The owning instance has claimed startup or is serving. Every authorization transaction checks the verified running marker committed by that instance. Any `RUNNING` marker seen by a new owner signals unsafe termination. |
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

### Startup and unsafe termination

Startup validates the database and schema under exclusive ownership and checks
the singleton marker against its latest service audit event. For a `CLEAN`
restart, a short transaction reserves startup by committing a `RUNNING`
marker with a `startup_pending` event before observing the clock. This
consumes the previous clean shutdown before a clock fault could be detected
and then lost. If the reservation cannot commit, startup stops before
sampling the clock or making an authorization decision. After reservation,
Gosung verifies the clock and previous boot identity, reconciles elapsed and
wall-clock expiry, and commits a verified `RUNNING` marker. Only then does
the in-process service become `READY`. A clean restart on the same boot
can resume still-valid durable sessions with their original deadlines.

A replacement that sees `RUNNING` atomically records `FAULTED` and
permanently forfeits outstanding active rewards. This preserves consumed daily
keys, original deadlines, terminal sessions, and valid unredeemed grants.
A changed boot identifier retains the separate clock lockdown behavior.
An unsafe marker cannot be cleared by a clock correction or ordinary restart.

### Shutdown and trusted recovery

Shutdown serializes with in-flight authorization decisions before entering
`DRAINING`. It then requires an `AuthorizationQuiescer` to establish that
all outstanding authorizations are unusable. After successful quiescence the
service reconciles durable session expiry, validates the clock and interlock,
and commits `CLEAN` as its final durable safety transition. Recording `CLEAN`
preserves valid reward entitlements for a later same-boot start. Failure to
establish quiescence, a detected fault, or an uncertain storage operation
prevents clean shutdown. `Close` releases ownership without certifying
shutdown and leaves a running marker unsafe. Future request handlers must
include publication of an authorization in the drain contract. Future leases
must expire or be independently revoked before quiescence succeeds.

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
clock fault. The recovery audit, any new clock baseline, and the verified
`RUNNING` marker commit before the service becomes `READY`. A failed or
interrupted recovery leaves an unsafe marker and requires another trusted
recovery attempt. An administrator cannot recover a missing or invalid marker
through this API.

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

Explicit provisioning initializes schema version 3, the policy metadata, and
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

### Migration and audit

Opening schema version 1 or 2 validates the prior schema, policy, and SQLite
integrity. Both paths upgrade to schema version 3 in one transaction.
Version 1 active rewards lacked boot-bound elapsed limits and are forfeited
with the existing migration cause. Version 2 active rewards lack a verified
service shutdown history and are forfeited with the service safety cause.
Migrations preserve grant identity, daily uniqueness, original wall and
stored elapsed deadlines, terminal session states, unredeemed grants, clock
baselines and faults, and existing audit history. The new service starts
`UNINITIALIZED` and still requires trusted administration. A failed migration
rolls back to the original version.

Lifecycle triggers append events for issuance, redemption, grant expiry,
session expiry, and forfeiture. Clock events record baseline migration,
initialization, faults, and recovery. Service events record the startup
reservation, verified start, trusted initialization or recovery, fault
transitions, and clean shutdown. The marker and its service event commit
together. Successful clock-validated service transitions include the wall
observation and boot identifier. Forfeitures based on an unsafe service
marker record their cause without estimating a clock timestamp. When a
clock-fault transaction cannot commit, the recovered database can identify
the unsafe termination but cannot reconstruct the lost clock fault reason
from the marker. Repeated reads of a committed fault leave audit history intact.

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
clock persistence and an interrupted recovery commit. Quiescence tests use
an internal synthetic implementation. Physical power loss, hot-journal
timing, physical storage failure, live workload termination, host suspend and
reboot, extended NTP behavior, and network filesystems remain unverified.

The next milestone adds protected local administration and `gosungctl`, with
Linux peer-credential checks and a bounded, versioned protocol. Resource
enrollment, independent watchdogs, lease issuance and renewal, and live
enforcement remain follow-on work.
