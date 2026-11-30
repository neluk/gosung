package lifecycle

import "database/sql"

// Migrate entirely under the opener's immediate transaction. Copy rows before
// installing the transition triggers so historical rows keep their identities,
// deadlines, and events. Version 1 active sessions have no usable elapsed clock.
func migrateSQLiteV1(tx *sql.Tx) error {
	return execSchema(tx, []string{
		`CREATE TEMP TABLE prior_grants AS SELECT * FROM grants`,
		`CREATE TEMP TABLE prior_events AS SELECT * FROM lifecycle_events`,
		`DROP TABLE lifecycle_events`,
		`DROP TABLE grants`,
		grantsTable,
		eventsTable,
		clockEventsTable,
		clockStateTable,
		`INSERT INTO grants (
			member, reward_day, resource, issued_at, midnight, grant_state, session_state,
			redeemed_at, deadline, terminal_at, clock_terminal
		)
		SELECT member, reward_day, resource, issued_at, midnight, grant_state,
			CASE WHEN session_state = 'active' THEN 'forfeited' ELSE session_state END,
			redeemed_at, deadline, terminal_at,
			CASE WHEN session_state = 'active' THEN 'migration' END
		FROM prior_grants`,
		`INSERT INTO lifecycle_events (member, reward_day, kind, occurred_at)
		SELECT member, reward_day, kind, occurred_at FROM prior_events`,
		`INSERT INTO lifecycle_events (member, reward_day, kind, clock_terminal)
		SELECT member, reward_day, 'forfeited', 'migration' FROM prior_grants WHERE session_state = 'active'`,
		`INSERT INTO clock_events (kind) VALUES ('migration')`,
		`INSERT INTO clock_state (id, event_id) VALUES (1, last_insert_rowid())`,
		`DROP TABLE prior_events`,
		`DROP TABLE prior_grants`,
	}, lifecycleGrantTriggers)
}

func migrateSQLiteV2(tx *sql.Tx) error {
	if err := execSchema(tx, []string{
		`CREATE TEMP TABLE prior_grants AS SELECT * FROM grants`,
		`CREATE TEMP TABLE prior_events AS SELECT * FROM lifecycle_events`,
		`DROP TABLE lifecycle_events`,
		`DROP TABLE grants`,
		grantsTableV3,
		eventsTableV3,
		`INSERT INTO grants SELECT * FROM prior_grants`,
		`INSERT INTO lifecycle_events SELECT * FROM prior_events`,
		`DROP TABLE prior_events`,
		`DROP TABLE prior_grants`,
		serviceEventsTable,
		serviceSafetyTable,
	}, lifecycleGrantTriggers); err != nil {
		return err
	}
	if err := forfeitServiceSessions(tx); err != nil {
		return err
	}
	return initializeSafety(tx, safetyMigrated)
}

func migrateSQLiteV3(tx *sql.Tx) error {
	return execSchema(tx, registrySchema)
}

func execSchema(tx *sql.Tx, groups ...[]string) error {
	for _, statements := range groups {
		for _, statement := range statements {
			if _, err := tx.Exec(statement); err != nil {
				return err
			}
		}
	}
	return nil
}
