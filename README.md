# Gosung policy and grant lifecycle

Gosung is Neluk's independent access enforcer. The policy core validates the
prototype policy and calculates calendar boundaries and deadlines. The lifecycle
uses that policy to track grants and sessions, with an in-memory store and
durable SQLite storage. The executable runs the SQLite and YAML dependency
smoke checks.

## Offline verification

Run from the repository root using the provisioned native Go 1.25.14 toolchain
and the checked-in vendor directory.

```sh
export PATH="/workspaces/linkport-monitor/.go-toolchain/bin:$PATH"
export GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=1
export GOFLAGS=-mod=vendor GOMAXPROCS=2

go test ./...
go test -race ./...
go test -race ./internal/lifecycle -run '^Test(SQLite)?Concurrent' -count=100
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
| `redeemed` | `forfeited` | The member terminates the session, a clock fault occurs, or migration finds an unverifiable active session. |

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

## Durable clock security

### Trusted clock and cumulative tolerance

Before a durable store can grant access, trusted internal administration calls
`RecoverClock` to establish its first baseline. A baseline records a realtime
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

Opening an initialized store checks its clock continuity. A same-boot service
restart can recover an active session when the clock validates, both original
deadlines remain in the future, and the grant still satisfies the policy. A
different boot identifier triggers durable lockdown and forfeiture, even when
the new boot's wall time looks correct. A fault survives service restart,
clock correction, and further reboots. A fresh or migrated database stays
closed to authorization until its first trusted initialization.

Trusted internal code calls `RecoverClock` after verifying the host clock.
The operation samples the clock itself and requires a valid observation. It
establishes a new baseline and records the transition. A healthy baseline
cannot be replaced by a recovery call. If recovery discovers a fresh fault,
that call records the fault and a subsequent explicit call can recover.
Recovered access requires ordinary grant checks, including the original
policy-local day and cutoff. Recovery preserves consumption and terminal
states and creates zero grants. The protected administrator interface is a
Phase 4 requirement.

## SQLite storage

Use a dedicated path in a trusted, writable local directory. Gosung creates a
missing file exclusively with mode `0600` and initializes schema version 2
and the policy metadata in one transaction. An existing file must have a
supported `PRAGMA user_version`, matching schema definitions, and the
configured policy identity. Opening runs SQLite integrity and foreign key
checks. Initialization failures may leave the newly created file for
inspection. An opener that encounters the file before initialization commits
can retry.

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

### Schema 1 migration and audit

Opening a version 1 database validates its schema, policy, and integrity
before migrating. Migration creates the clock tables and upgrades the grant
tables in a single transaction. It preserves grant IDs, daily uniqueness,
original redemption instants and wall deadlines, terminal states, and audit
history. Version 1 active sessions are permanently forfeited because the
schema had no boot-bound elapsed timing. Version 1 unredeemed grants remain
eligible for ordinary validation after trusted initialization. A failed
migration rolls back to version 1.

Lifecycle triggers append events for issuance, redemption, grant expiry,
session expiry, and forfeiture. Clock events record migration, initialization,
fault reasons, and recovery. Clock-driven terminal events record their
cause. A valid fault observation can have a wall time before redemption.
Migration forfeitures and faults without a valid wall sample record a missing
timestamp instead of an estimated time. Repeated observations of an already
committed fault leave the audit history unchanged.

### Storage failures and deployment limits

Database or transaction errors deny the request and suppress any success
result. If Gosung detects a fault and the transaction fails, a process-wide
latch for that database file denies subsequent authorization across its
connections and retries the original lockdown before any further clock
validation or recovery. Clock correction and reopening the file in the same
process leave the latch in effect until commit. An incident that never
committed cannot be recovered from that database after the process is lost.
Keep authorization disabled at the service boundary, report the storage
failure, and retry the lockdown in the detecting process once storage is
available. A restart after losing that process requires an independent
operator hold and reconciliation of the outstanding fault and rewards before
serving authorization again.

The host kernel, clock sources, privileged administrator, trusted in-process
callers, policy, and SQLite file and directory are within the trust boundary.
Restricted members require access controls that keep those inputs, boot
identifiers, and recovery capability out of their control. Compromised
privileged components, fabricated trusted samples, and arbitrary database
rollback are outside the threat model.

Tests use synthetic observations to simulate suspension, time adjustments,
reboots, and ordering across independent connections. The Linux provider test
only reads the host clocks and boot identifier. Actual live host suspend and
reboot behavior and long-running NTP compatibility remain unverified.
Power loss, abrupt process termination with a hot journal, physical storage
failures, and network filesystems also remain unverified.

Clock decisions reflect the observation made inside a request. Continuous
monitoring, independent resource watchdogs, and resource termination require
later deployment work, along with protected administration and authenticated
integration. Phase 3B provides the clock and durable lifecycle core.
