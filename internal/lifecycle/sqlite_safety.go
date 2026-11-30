package lifecycle

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"gosung/internal/clock"
	"gosung/internal/policy"
)

type safetyState string

const (
	safetyUninitialized safetyState = "UNINITIALIZED"
	safetyClean         safetyState = "CLEAN"
	safetyRunning       safetyState = "RUNNING"
	safetyFaulted       safetyState = "FAULTED"
)

type safetyEvent string

const (
	safetyCreated          safetyEvent = "created"
	safetyMigrated         safetyEvent = "migration"
	safetyInitialized      safetyEvent = "initialized"
	safetyStarting         safetyEvent = "startup_pending"
	safetyStarted          safetyEvent = "started"
	safetyRecovered        safetyEvent = "recovered"
	safetyShutdown         safetyEvent = "clean_shutdown"
	safetyUnsafeRestart    safetyEvent = "unsafe_restart"
	safetyClockFault       safetyEvent = "clock_fault"
	safetyStorageFailure   safetyEvent = "storage_failure"
	safetyQuiescenceFailed safetyEvent = "quiescence_failure"
	safetyUnverified       safetyEvent = "unverified_sessions"
)

const serviceEventsTable = `CREATE TABLE service_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL CHECK (kind IN ('created', 'migration', 'initialized', 'startup_pending', 'started',
		'recovered', 'clean_shutdown', 'unsafe_restart', 'clock_fault', 'storage_failure',
		'quiescence_failure', 'unverified_sessions')),
	wall BLOB CHECK (length(wall) = 12),
	boot_id TEXT CHECK (length(boot_id) = 36),
	CHECK (
		(kind IN ('initialized', 'started', 'recovered', 'clean_shutdown') AND wall IS NOT NULL AND boot_id IS NOT NULL)
		OR (kind NOT IN ('initialized', 'started', 'recovered', 'clean_shutdown') AND wall IS NULL AND boot_id IS NULL)
	)
) STRICT`

const serviceSafetyTable = `CREATE TABLE service_safety (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	state TEXT NOT NULL CHECK (state IN ('UNINITIALIZED', 'CLEAN', 'RUNNING', 'FAULTED')),
	event_id INTEGER NOT NULL REFERENCES service_events (id)
) STRICT`

var (
	errSafetyState    = errors.New("inconsistent service safety state")
	errPersistedGrant = errors.New("inconsistent persisted grant")
)

func (g *grant) validPersisted(p policy.Policy) bool {
	return validIdentities(g.id.Member, g.id.Resource) && g.valid(p) && (g.bootID == "" || g.validElapsed())
}

func (s *sqliteStore) withAccessClock(work clockWork) error {
	if !s.serviceOwned {
		return s.withClock(false, work)
	}
	var marker safetyMarker
	return s.withClockPrepared(false, func(tx *sql.Tx) error {
		var err error
		marker, err = loadSafety(tx)
		if err == nil && (marker.state != safetyRunning || marker != s.running) {
			err = errSafetyState
		}
		return err
	}, func(tx *sql.Tx, sample clockView) (error, error) {
		if marker.boot != sample.BootID {
			return nil, errSafetyState
		}
		return work(tx, sample)
	})
}

type safetyMarker struct {
	state safetyState
	event int64
	boot  string
}

func (event safetyEvent) state() safetyState {
	switch event {
	case safetyCreated, safetyMigrated:
		return safetyUninitialized
	case safetyInitialized, safetyStarting, safetyStarted, safetyRecovered:
		return safetyRunning
	case safetyShutdown:
		return safetyClean
	case safetyUnsafeRestart, safetyClockFault, safetyStorageFailure, safetyQuiescenceFailed, safetyUnverified:
		return safetyFaulted
	}
	return ""
}

func loadSafety(tx *sql.Tx) (safetyMarker, error) {
	var marker safetyMarker
	var latest int64
	var kind safetyEvent
	var at []byte
	var boot sql.NullString
	err := tx.QueryRow(`SELECT s.state, s.event_id, (SELECT max(id) FROM service_events), e.kind, e.wall, e.boot_id
		FROM service_safety s JOIN service_events e ON e.id = s.event_id WHERE s.id = 1`).Scan(
		&marker.state, &marker.event, &latest, &kind, &at, &boot)
	if err != nil {
		return safetyMarker{}, fmt.Errorf("%w: %w", errSafetyState, err)
	}
	if marker.event <= 0 || marker.event != latest || kind.state() != marker.state || kind.state() == "" {
		return safetyMarker{}, errSafetyState
	}
	if kind != safetyStarting && (marker.state == safetyRunning || marker.state == safetyClean) {
		var wall time.Time
		if decodeTime(at, &wall) != nil || !clock.ValidWall(wall) || !clock.ValidBootID(boot.String) {
			return safetyMarker{}, errSafetyState
		}
		marker.boot = boot.String
	} else if at != nil || boot.Valid {
		return safetyMarker{}, errSafetyState
	}
	return marker, nil
}

func insertSafetyEvent(tx *sql.Tx, event safetyEvent, sample *clockView) (int64, error) {
	var at []byte
	var boot any
	if sample != nil {
		at, boot = encodeTime(sample.Wall), sample.BootID
	}
	result, err := tx.Exec("INSERT INTO service_events (kind, wall, boot_id) VALUES (?, ?, ?)", event, at, boot)
	if err != nil {
		return 0, err
	}
	return result.LastInsertId()
}

func initializeSafety(tx *sql.Tx, event safetyEvent) error {
	id, err := insertSafetyEvent(tx, event, nil)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO service_safety (id, state, event_id) VALUES (1, ?, ?)", event.state(), id)
	return err
}

func transitionSafety(tx *sql.Tx, from safetyMarker, event safetyEvent, sample *clockView) (safetyMarker, error) {
	id, err := insertSafetyEvent(tx, event, sample)
	if err != nil {
		return safetyMarker{}, err
	}
	result, err := tx.Exec("UPDATE service_safety SET state = ?, event_id = ? WHERE id = 1 AND event_id = ?",
		event.state(), id, from.event)
	if err != nil {
		return safetyMarker{}, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return safetyMarker{}, err
	}
	if count != 1 {
		return safetyMarker{}, errSafetyState
	}
	next := safetyMarker{state: event.state(), event: id}
	if sample != nil {
		next.boot = sample.BootID
	}
	return next, nil
}

func forfeitServiceSessions(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE grants SET session_state = 'forfeited', terminal_at = NULL, clock_terminal = 'service_safety'
		WHERE session_state = 'active'`)
	return err
}

// verifyServiceGrants checks each durable reward and its audit. With a trusted
// sample it also reconciles elapsed and wall expiry without extending any reward.
func verifyServiceGrants(tx *sql.Tx, p policy.Policy, sample *clockView) error {
	rows, err := tx.Query("SELECT member, reward_day FROM grants")
	if err != nil {
		return err
	}
	defer rows.Close()
	var changes []*grant
	var day policy.Date
	if sample != nil {
		day, err = p.CalendarDay(sample.wallHigh)
		if err != nil {
			return err
		}
	}
	for rows.Next() {
		var key memberDay
		var date string
		if err := rows.Scan(&key.member, &date); err != nil {
			return err
		}
		// Stored keys use an unpadded year and two digits for month and day.
		var year, month, monthDay int
		if _, err := fmt.Sscanf(date, "%d-%d-%d", &year, &month, &monthDay); err != nil {
			return err
		}
		key.day = policy.Date{Year: year, Month: time.Month(month), Day: monthDay}
		if rewardDay(key) != date {
			return errors.New("invalid persisted grant key")
		}
		g, err := loadGrant(tx, key)
		if err != nil {
			return err
		}
		if g == nil || !g.validPersisted(p) {
			return errPersistedGrant
		}
		if sample == nil || (g.session != SessionActive && g.state != GrantIssued) {
			continue
		}
		before := *g
		// The high water can establish expiry during a tolerated rollback.
		// Ordinary requests still validate their current realtime observation.
		if err := g.evaluate(p, g.id, day, sample.wallHigh, sample); err != nil {
			if !errors.Is(err, ErrDenied) {
				return err
			}
			continue
		}
		if *g != before {
			if g.clockTerminal == terminalElapsed {
				g.terminalAt = sample.Wall
			}
			changes = append(changes, g)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, g := range changes {
		if err := saveGrant(tx, g, false); err != nil {
			return err
		}
	}
	return nil
}
