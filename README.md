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
gofmt -l internal/policy internal/lifecycle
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
| `redeemed` | `expired` | The session reaches its deadline or the local day ends. |
| `redeemed` | `forfeited` | The member voluntarily terminates an active session. |

An active redemption retry returns the original redemption instant and deadline.
Admission requires a matching grant, authenticated member, and requested
resource, with time remaining on the same local date. `Status` reports the
remaining duration without issuing or redeeming a grant. Expiry is evaluated
when the matching record is accessed. Disconnecting has no state transition.
Reconnecting uses the same admission check and the original deadline. Expiry and
forfeiture are terminal, and repeated termination preserves the terminal state.

Both stores use the same lifecycle and policy code. `lifecycle.New` keeps
records in memory and serializes operations with a mutex. Use
`lifecycle.OpenSQLite(path, policy)` and `Close` for a durable store.

## SQLite storage

Use a dedicated path in a trusted, writable local directory. Gosung creates a
missing file exclusively with mode `0600` and initializes schema version 1
and the policy metadata in one transaction. An existing file must have the
supported `PRAGMA user_version`, schema definitions, and policy identity.
Opening runs SQLite integrity and foreign key checks. Initialization failures
may leave the newly created file at the path for inspection. A concurrent
opener that encounters the file before initialization commits can retry.

- The grant ID is the member, resource, and policy-local date. The primary
  key is the member and date, so resources share one reward on any given date.
  Each grant row stores issuance time, the absolute local-day boundary, and
  zero or one session. Redemption updates that row with the original
  redemption instant and deadline.
- Strict tables, checks, foreign keys, and triggers enforce record shape and
  forward-only transitions. Grant identity, ownership, issuance time, and
  day boundary are immutable. After redemption the redemption instant and
  deadline are also immutable. Terminal rows retain the transition and the
  observation time, and continue to occupy the daily key.
- Timestamps store signed Unix seconds and nanoseconds in an ordered binary
  representation. SQLite status snapshots return redemption and deadline
  instants in UTC.
- Each operation starts `BEGIN IMMEDIATE` before reading the record. Competing
  writers on independent connections serialize in SQLite. Admission uses
  this transaction to validate the matching durable record and reconcile
  expiry. The result is returned after commit. Busy, commit, and other storage
  errors fail closed, as do a changed database file or schema and an
  inconsistent matching record.

Each open store uses one SQLite connection at a time with a private page cache.
Gosung requires the `DELETE` rollback-journal mode and uses
`synchronous=EXTRA` to sync the rollback journal and database when needed,
including syncing the journal directory after journal deletion at commit.
SQLite waits up to five seconds per busy wait. The driver applies the busy
timeout, foreign keys, check enforcement, recursive triggers, and synchronous
mode to each connection. Open verifies these settings. Transactions also
check the journal mode, schema version, schema change counter, and policy
identity.

### Restart recovery and audit

After a close and reopen, a matching active session has the remaining time
until its original deadline. Expiry is reconciled on the first matching
request that observes the elapsed deadline or ended local day. That request
can commit expiry even if it denies redemption or admission. Once stored,
expiry and forfeiture survive subsequent restarts. A new date can receive its
own grant through fresh trusted eligibility.

The policy identity includes the configured timezone name, reward duration, and
cutoff. Gosung rejects a different policy on the same database, including a
different name for an equivalent timezone. It checks the stored local day, day
boundary, and deadline against the loaded policy when using a record.

SQLite triggers append an event in the same transaction as issuance,
redemption, grant expiry, session expiry, or forfeiture. The event records
the grant key, transition kind, and trusted observation time. Only those
transitions append events, so retries preserve the existing event history.

## Limitations and next milestone

Phase 3A tests restart recovery with trusted time inputs. Callers supply
authenticated member identities and trusted time. Host clock rollback, forward
jumps, and suspend behavior are outside this milestone. Keep the IANA timezone
data stable for a database. Go uses its available IANA rules, whose version
can change independently of the stored policy identity.

Tests cover close and reopen, connection contention, rejected database files,
and injected statement and commit failures. Power loss, abrupt process
termination with a hot journal, real disk or filesystem faults, and behavior
on network filesystems remain unverified.

The next milestone is clock-anomaly handling. Protected administration
and live resource enforcement are separate milestones.
