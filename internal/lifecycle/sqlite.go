package lifecycle

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/mattn/go-sqlite3"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

var (
	// ErrStorage indicates an unavailable, incompatible, or inconsistent database.
	ErrStorage = errors.New("lifecycle storage failure")
	// ErrIncompatiblePolicy indicates a policy different from the persisted policy.
	ErrIncompatiblePolicy = errors.New("lifecycle database policy differs")
)

const sqliteBusyMillis = 5000
const evidenceApplicationID = 0x47534e47

type sqliteStore struct {
	db              *sql.DB
	path            string
	file            os.FileInfo
	identity        string
	schemaCookie    int
	clock           clock.Source
	guard           *clockGuard
	serviceOwned    bool
	evidenceID      string
	enrolling       bool
	onClockFault    func(faultReason) error
	running         safetyMarker // Set by the Service while its operation mutex is held.
	trackRedemption bool
	redemption      consumptionFence
	commit          func(*sql.Tx) error // Optional test injection at the actual commit boundary.
}

// OpenSQLite opens a lifecycle database at path or initializes a new file if
// the path is absent. It uses the native host clock.
func OpenSQLite(path string, p policy.Policy) (*DurableStore, error) {
	return OpenSQLiteWithClock(path, p, clock.Native{})
}

// OpenSQLiteWithClock supplies a trusted clock source to the durable lifecycle.
// This is a lower-level API. Service callers must use the Service boundary.
func OpenSQLiteWithClock(path string, p policy.Policy, source clock.Source) (*DurableStore, error) {
	if source == nil {
		return nil, ErrInvalidInput
	}
	identity, err := p.StorageIdentity()
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, fmt.Errorf("%w: empty SQLite path", ErrStorage)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve SQLite path: %w", ErrStorage, err)
	}

	f, err := os.OpenFile(absolute, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	created := err == nil
	if created {
		if err := f.Close(); err != nil {
			return nil, fmt.Errorf("%w: close new SQLite file: %w", ErrStorage, err)
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%w: create SQLite file: %w", ErrStorage, err)
	}
	file, err := os.Stat(absolute)
	if err != nil {
		return nil, fmt.Errorf("%w: stat SQLite file: %w", ErrStorage, err)
	}
	if !file.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: SQLite path is not a regular file", ErrStorage)
	}
	store, err := openSQLiteFile(absolute, file, identity, p, source, created, "", false)
	if err != nil {
		return nil, err
	}
	if err := store.CheckClock(); err != nil && !errors.Is(err, ErrClockFault) &&
		!errors.Is(err, ErrClockUninitialized) {
		store.Close()
		return nil, err
	}
	return store, nil
}

func openSQLiteFile(absolute string, file os.FileInfo, identity string, p policy.Policy, source clock.Source,
	created bool, evidenceID string, enrollEvidence bool,
) (*DurableStore, error) {
	db, err := sql.Open("sqlite3", sqliteURI(absolute))
	if err != nil {
		return nil, fmt.Errorf("%w: open SQLite: %w", ErrStorage, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	storage := &sqliteStore{db: db, path: absolute, file: file, identity: identity, clock: source,
		serviceOwned: evidenceID != "", evidenceID: evidenceID, enrolling: enrollEvidence}
	if err := storage.initialize(created); err != nil {
		db.Close()
		return nil, fmt.Errorf("%w: initialize SQLite: %w", ErrStorage, err)
	}
	storage.enrolling = false
	storage.guard = acquireClockGuard(file)
	return &DurableStore{policy: p, sqlite: storage}, nil
}

func sqliteURI(absolute string) string {
	uri := url.URL{Scheme: "file", Path: absolute}
	uri.RawQuery = url.Values{
		"mode":                      {"rw"},
		"cache":                     {"private"},
		"_busy_timeout":             {fmt.Sprint(sqliteBusyMillis)},
		"_foreign_keys":             {"on"},
		"_ignore_check_constraints": {"off"},
		"_recursive_triggers":       {"on"},
		"_synchronous":              {"EXTRA"},
		"_txlock":                   {"immediate"},
	}.Encode()
	return uri.String()
}

func (s *sqliteStore) initialize(created bool) error {
	tx, err := retrySQLite(s.db.Begin)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if err := verifySQLiteSettings(tx); err != nil {
		return err
	}
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	switch {
	case created && version == 0:
		if err := execSchema(tx, lifecycleSchema); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO lifecycle_policy (id, identity) VALUES (1, ?)", s.identity); err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO clock_state (id) VALUES (1)"); err != nil {
			return err
		}
		if err := initializeSafety(tx, safetyCreated); err != nil {
			return err
		}
	case version >= 1 && version < lifecycleSchemaVersion:
		priorSchema := [][]string{lifecycleSchemaV1, lifecycleSchemaV2, lifecycleSchemaV3, lifecycleSchemaV4}[version-1]
		if err := verifyLifecycleSchema(tx, priorSchema); err != nil {
			return err
		}
		if err := s.checkPolicy(tx, s.enrolling); err != nil {
			return err
		}
		if err := verifySQLiteIntegrity(tx); err != nil {
			return err
		}
		if version == 1 {
			if err := migrateSQLiteV1(tx); err != nil {
				return err
			}
		}
		if version <= 2 {
			if err := migrateSQLiteV2(tx); err != nil {
				return err
			}
		}
		if version <= 3 {
			if err := migrateSQLiteV3(tx); err != nil {
				return err
			}
		}
		if err := execSchema(tx, storageRecoverySchema); err != nil {
			return err
		}
	case version != lifecycleSchemaVersion:
		return fmt.Errorf("unsupported lifecycle schema version %d", version)
	}

	if version != lifecycleSchemaVersion {
		// SQLite PRAGMA assignments do not accept bound parameters.
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", lifecycleSchemaVersion)); err != nil {
			return err
		}
	}
	if err := verifyLifecycleSchema(tx, lifecycleSchema); err != nil {
		return err
	}
	if err := s.checkPolicy(tx, s.enrolling); err != nil {
		return err
	}
	if err := verifySQLiteIntegrity(tx); err != nil {
		return err
	}
	if s.enrolling {
		// Bind the journal installation in the existing policy row. Older
		// binaries refuse the tagged identity instead of bypassing evidence.
		if _, err := tx.Exec("UPDATE lifecycle_policy SET identity = ? WHERE id = 1 AND identity = ?",
			s.boundPolicy(), s.identity); err != nil {
			return err
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA application_id = %d", evidenceApplicationID)); err != nil {
			return err
		}
	}
	if err := tx.QueryRow("PRAGMA schema_version").Scan(&s.schemaCookie); err != nil {
		return err
	}
	if err := s.verifyFile(); err != nil {
		return err
	}
	return tx.Commit()
}

func verifyJournalMode(tx *sql.Tx) error {
	var journal string
	if err := tx.QueryRow("PRAGMA journal_mode").Scan(&journal); err != nil {
		return err
	}
	if journal != "delete" {
		return fmt.Errorf("SQLite journal mode is %q, expected delete", journal)
	}
	return nil
}

func verifySQLiteSettings(tx *sql.Tx) error {
	if err := verifyJournalMode(tx); err != nil {
		return err
	}
	for _, setting := range []struct {
		query string
		want  int
	}{
		{"PRAGMA synchronous", 3}, // EXTRA
		{"PRAGMA foreign_keys", 1},
		{"PRAGMA ignore_check_constraints", 0},
		{"PRAGMA recursive_triggers", 1},
		{"PRAGMA busy_timeout", sqliteBusyMillis},
	} {
		var value int
		if err := tx.QueryRow(setting.query).Scan(&value); err != nil {
			return err
		}
		if value != setting.want {
			return fmt.Errorf("%s returned %d, expected %d", setting.query, value, setting.want)
		}
	}
	return nil
}

func verifyLifecycleSchema(tx *sql.Tx, definitions []string) error {
	expected := make(map[string]bool, len(definitions))
	for _, definition := range definitions {
		expected[definition] = true
	}
	rows, err := tx.Query("SELECT sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var definition string
		if err := rows.Scan(&definition); err != nil {
			return err
		}
		if !expected[definition] {
			return errors.New("unexpected lifecycle schema definition")
		}
		delete(expected, definition)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(expected) != 0 {
		return errors.New("incomplete lifecycle schema")
	}
	return nil
}

func verifySQLiteIntegrity(tx *sql.Tx) error {
	var check string
	if err := tx.QueryRow("PRAGMA integrity_check(1)").Scan(&check); err != nil {
		return err
	}
	if check != "ok" {
		return fmt.Errorf("SQLite integrity check failed: %s", check)
	}
	rows, err := tx.Query("PRAGMA foreign_key_check")
	if err != nil {
		return err
	}
	defer rows.Close()
	if rows.Next() {
		return errors.New("SQLite foreign key check failed")
	}
	return rows.Err()
}

func (s *sqliteStore) verifyPolicy(tx *sql.Tx) error {
	return s.checkPolicy(tx, false)
}

func (s *sqliteStore) boundPolicy() string {
	return s.identity + "|evidence:" + s.evidenceID
}

func (s *sqliteStore) checkPolicy(tx *sql.Tx, enrollEvidence bool) error {
	var identity string
	if err := tx.QueryRow("SELECT identity FROM lifecycle_policy WHERE id = 1").Scan(&identity); err != nil {
		return err
	}
	if !s.serviceOwned {
		if identity != s.identity {
			return ErrIncompatiblePolicy
		}
		return nil
	}
	var applicationID int
	if err := tx.QueryRow("PRAGMA application_id").Scan(&applicationID); err != nil {
		return err
	}
	switch {
	case identity == s.boundPolicy() && applicationID == evidenceApplicationID:
		return nil
	case enrollEvidence && identity == s.identity && applicationID == 0:
		return nil
	default:
		return ErrIncompatiblePolicy
	}
}

func (s *sqliteStore) verifyDatabase(tx *sql.Tx) error {
	verifySettings := verifyJournalMode
	if s.serviceOwned {
		verifySettings = verifySQLiteSettings
	}
	if err := verifySettings(tx); err != nil {
		return err
	}
	var version, cookie int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if err := tx.QueryRow("PRAGMA schema_version").Scan(&cookie); err != nil {
		return err
	}
	if version != lifecycleSchemaVersion || cookie != s.schemaCookie {
		return errors.New("lifecycle schema version or definition changed")
	}
	return s.verifyPolicy(tx)
}

func (s *sqliteStore) verifyFile() error {
	current, err := os.Stat(s.path)
	if err != nil {
		return err
	}
	if !os.SameFile(current, s.file) {
		return errors.New("lifecycle database file was replaced")
	}
	return nil
}

// transact publishes a decision only after a successful commit. A decision
// can be a denial that still commits expiry or a clock fault.
func (s *sqliteStore) transact(work func(*sql.Tx) (decision, failure error)) error {
	if err := s.verifyFile(); err != nil {
		return fmt.Errorf("%w: check lifecycle database file: %w", ErrStorage, err)
	}
	tx, err := retrySQLite(s.db.Begin)
	if err != nil {
		return fmt.Errorf("%w: begin lifecycle transaction: %w", ErrStorage, err)
	}
	defer tx.Rollback()
	if s.trackRedemption {
		s.redemption = consumptionFence{}
	}
	if err := s.verifyDatabase(tx); err != nil {
		return fmt.Errorf("%w: verify lifecycle database: %w", ErrStorage, err)
	}
	decision, err := work(tx)
	if err != nil {
		return fmt.Errorf("%w: lifecycle transaction: %w", ErrStorage, err)
	}
	var tail recoveryClock
	if s.trackRedemption && s.redemption.Member != "" && decision == nil {
		var err error
		tail, err = readRecoveryClock(tx)
		if err != nil {
			return fmt.Errorf("%w: read redemption clock receipt: %w", ErrStorage, err)
		}
	}
	commit := s.commit
	if commit == nil {
		commit = (*sql.Tx).Commit
	}
	if err := commit(tx); err != nil {
		var sqliteErr sqlite3.Error
		if tail != (recoveryClock{}) && errors.As(err, &sqliteErr) && sqliteErr.Code == sqlite3.ErrIoErr {
			return &redemptionCommitFailure{s.redemption, tail, err}
		}
		return fmt.Errorf("%w: commit lifecycle transaction: %w", ErrStorage, err)
	}
	if err := s.verifyFile(); err != nil {
		return fmt.Errorf("%w: check lifecycle database file after commit: %w", ErrStorage, err)
	}
	return decision
}

// Count both present and matching events. The event primary key and the
// expected count together detect missing, unexpected, or inconsistent events.
const readGrant = `
	SELECT g.resource, g.issued_at, g.midnight, g.grant_state, g.session_state,
		g.redeemed_at, g.deadline, g.terminal_at, g.boot_id, g.boot_started, g.boot_deadline, g.clock_terminal,
		count(e.kind),
		count(CASE WHEN
			(e.kind = 'issued' AND e.occurred_at = g.issued_at)
			OR (e.kind = 'redeemed' AND e.occurred_at = g.redeemed_at)
			OR (e.kind = 'grant_expired' AND g.grant_state = 'expired' AND e.occurred_at = g.terminal_at)
			OR (e.kind = 'session_expired' AND g.session_state = 'expired' AND e.occurred_at IS g.terminal_at AND e.clock_terminal IS g.clock_terminal)
			OR (e.kind = 'forfeited' AND g.session_state = 'forfeited' AND e.occurred_at IS g.terminal_at AND e.clock_terminal IS g.clock_terminal)
		THEN 1 END)
	FROM grants g
	LEFT JOIN lifecycle_events e ON e.member = g.member AND e.reward_day = g.reward_day
	WHERE g.member = ? AND g.reward_day = ?
	GROUP BY g.member, g.reward_day`

func loadGrant(tx *sql.Tx, key memberDay) (*grant, error) {
	g := grant{id: GrantID{Member: key.member, Day: key.day}}
	var issued, midnight, redeemed, deadline, terminal []byte
	var events, matching, expected int
	var bootID, clockTerminal sql.NullString
	var bootStart, bootEnd sql.NullInt64
	err := tx.QueryRow(readGrant, key.member, rewardDay(key)).Scan(
		&g.id.Resource, &issued, &midnight, &g.state, &g.session, &redeemed, &deadline, &terminal,
		&bootID, &bootStart, &bootEnd, &clockTerminal, &events, &matching,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	expected = 1 // issuance
	if redeemed != nil {
		expected++
	}
	if g.state == GrantExpired || g.session == SessionExpired || g.session == SessionForfeited {
		expected++
	}
	if events != expected || matching != expected {
		return nil, errors.New("grant has inconsistent audit events")
	}
	for _, field := range []struct {
		encoded []byte
		dest    *time.Time
	}{
		{issued, &g.issuedAt}, {midnight, &g.midnight}, {redeemed, &g.redeemedAt},
		{deadline, &g.deadline}, {terminal, &g.terminalAt},
	} {
		if err := decodeTime(field.encoded, field.dest); err != nil {
			return nil, err
		}
	}
	g.bootID, g.bootStarted, g.bootDeadline = bootID.String, time.Duration(bootStart.Int64), time.Duration(bootEnd.Int64)
	g.clockTerminal = clockTerminal.String
	return &g, nil
}

func saveGrant(tx *sql.Tx, g *grant, insert bool) error {
	day := rewardDay(memberDay{member: g.id.Member, day: g.id.Day})
	if insert {
		_, err := tx.Exec(`
			INSERT INTO grants (member, reward_day, resource, issued_at, midnight, grant_state, session_state)
			VALUES (?, ?, ?, ?, ?, ?, ?)`,
			g.id.Member, day, g.id.Resource, encodeTime(g.issuedAt), encodeTime(g.midnight), g.state, g.session)
		return err
	}
	var bootID, bootStart, bootEnd, clockTerminal any
	if g.bootID != "" {
		bootID, bootStart, bootEnd = g.bootID, g.bootStarted, g.bootDeadline
	}
	if g.clockTerminal != "" {
		clockTerminal = g.clockTerminal
	}
	result, err := tx.Exec(`
		UPDATE grants SET grant_state = ?, session_state = ?, redeemed_at = ?, deadline = ?, terminal_at = ?,
			boot_id = ?, boot_started = ?, boot_deadline = ?, clock_terminal = ?
		WHERE member = ? AND reward_day = ?`, g.state, g.session,
		encodeTime(g.redeemedAt), encodeTime(g.deadline), encodeTime(g.terminalAt),
		bootID, bootStart, bootEnd, clockTerminal, g.id.Member, day)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("updated %d grant rows, expected one", count)
	}
	return nil
}

func rewardDay(key memberDay) string {
	return fmt.Sprintf("%d-%02d-%02d", key.day.Year, key.day.Month, key.day.Day)
}

// Store Unix seconds with the sign bit flipped, then nanoseconds, in big
// endian order. SQLite BLOB comparisons then follow chronological order,
// including instants before 1970. A missing instant is SQL NULL.
func encodeTime(at time.Time) []byte {
	if at.IsZero() {
		return nil
	}
	encoded := make([]byte, 12)
	binary.BigEndian.PutUint64(encoded, uint64(at.Unix())^(1<<63))
	binary.BigEndian.PutUint32(encoded[8:], uint32(at.Nanosecond()))
	return encoded
}

func decodeTime(encoded []byte, dest *time.Time) error {
	if encoded == nil {
		return nil
	}
	if len(encoded) != 12 || binary.BigEndian.Uint32(encoded[8:]) >= 1_000_000_000 {
		return errors.New("invalid stored timestamp")
	}
	seconds := int64(binary.BigEndian.Uint64(encoded) ^ (1 << 63))
	at := time.Unix(seconds, int64(binary.BigEndian.Uint32(encoded[8:]))).UTC()
	if at.IsZero() {
		return errors.New("invalid zero stored timestamp")
	}
	*dest = at
	return nil
}
