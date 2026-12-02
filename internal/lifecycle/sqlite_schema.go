package lifecycle

const lifecycleSchemaVersion = 5

// Schema 1 definitions are frozen for exact validation before migration.
const policyTable = `CREATE TABLE lifecycle_policy (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		identity TEXT NOT NULL
	) STRICT`

const grantsV1 = `CREATE TABLE grants (
		member TEXT NOT NULL,
		reward_day TEXT NOT NULL,
		resource TEXT NOT NULL,
		issued_at BLOB NOT NULL CHECK (length(issued_at) = 12),
		midnight BLOB NOT NULL CHECK (length(midnight) = 12 AND midnight > issued_at),
		grant_state TEXT NOT NULL,
		session_state TEXT NOT NULL,
		redeemed_at BLOB CHECK (length(redeemed_at) = 12 AND redeemed_at >= issued_at),
		deadline BLOB CHECK (length(deadline) = 12 AND deadline > redeemed_at AND deadline <= midnight),
		terminal_at BLOB CHECK (length(terminal_at) = 12 AND terminal_at >= issued_at),
		PRIMARY KEY (member, reward_day),
		CHECK (
			(grant_state = 'issued' AND session_state = 'none' AND
				redeemed_at IS NULL AND deadline IS NULL AND terminal_at IS NULL)
			OR (grant_state = 'expired' AND session_state = 'none' AND
				redeemed_at IS NULL AND deadline IS NULL AND terminal_at IS NOT NULL)
			OR (grant_state = 'redeemed' AND redeemed_at IS NOT NULL AND deadline IS NOT NULL AND (
				(session_state = 'active' AND terminal_at IS NULL)
				OR (session_state = 'expired' AND terminal_at IS NOT NULL AND terminal_at >= redeemed_at)
				OR (session_state = 'forfeited' AND terminal_at IS NOT NULL AND
					terminal_at >= redeemed_at AND terminal_at < deadline)
			))
		)
	) STRICT`

const eventsV1 = `CREATE TABLE lifecycle_events (
		member TEXT NOT NULL,
		reward_day TEXT NOT NULL,
		kind TEXT NOT NULL CHECK (kind IN ('issued', 'redeemed', 'grant_expired', 'session_expired', 'forfeited')),
		occurred_at BLOB NOT NULL CHECK (length(occurred_at) = 12),
		PRIMARY KEY (member, reward_day, kind),
		FOREIGN KEY (member, reward_day) REFERENCES grants (member, reward_day)
	) STRICT`

const grantStartTrigger = `CREATE TRIGGER grants_start_issued BEFORE INSERT ON grants
	WHEN NEW.grant_state <> 'issued'
	BEGIN
		SELECT RAISE(ABORT, 'a grant must start issued');
	END`

const grantDeleteTrigger = `CREATE TRIGGER grants_keep_identity BEFORE DELETE ON grants
	BEGIN
		SELECT RAISE(ABORT, 'a grant cannot be deleted');
	END`

const grantForwardV1 = `CREATE TRIGGER grants_forward_only BEFORE UPDATE ON grants
	WHEN NOT (
		NEW.member IS OLD.member AND NEW.reward_day IS OLD.reward_day AND NEW.resource IS OLD.resource AND
		NEW.issued_at IS OLD.issued_at AND NEW.midnight IS OLD.midnight AND (
			(OLD.grant_state = 'issued' AND (
				NEW.grant_state = 'expired' OR
				(NEW.grant_state = 'redeemed' AND NEW.session_state = 'active')
			))
			OR (OLD.session_state = 'active' AND NEW.grant_state = 'redeemed' AND
				NEW.session_state IN ('expired', 'forfeited') AND
				NEW.redeemed_at IS OLD.redeemed_at AND NEW.deadline IS OLD.deadline)
		)
	)
	BEGIN
		SELECT RAISE(ABORT, 'invalid grant transition');
	END`

const grantIssueAuditTrigger = `CREATE TRIGGER grants_audit_issue AFTER INSERT ON grants
	BEGIN
		INSERT INTO lifecycle_events (member, reward_day, kind, occurred_at)
		VALUES (NEW.member, NEW.reward_day, 'issued', NEW.issued_at);
	END`

const grantUpdateAuditV1 = `CREATE TRIGGER grants_audit_update AFTER UPDATE ON grants
	BEGIN
		INSERT INTO lifecycle_events (member, reward_day, kind, occurred_at)
		VALUES (NEW.member, NEW.reward_day,
			CASE
				WHEN NEW.grant_state = 'expired' THEN 'grant_expired'
				WHEN NEW.session_state = 'expired' THEN 'session_expired'
				WHEN NEW.session_state = 'forfeited' THEN 'forfeited'
				ELSE 'redeemed'
			END,
			coalesce(NEW.terminal_at, NEW.redeemed_at));
	END`

var lifecycleSchemaV1 = []string{
	policyTable, grantsV1, eventsV1, grantStartTrigger, grantDeleteTrigger,
	grantForwardV1, grantIssueAuditTrigger, grantUpdateAuditV1,
}

const terminalKindsV2 = "'elapsed', 'clock_fault', 'migration'"
const terminalKindsV3 = terminalKindsV2 + ", 'service_safety'"

const grantTableStart = `CREATE TABLE grants (
	member TEXT NOT NULL,
	reward_day TEXT NOT NULL,
	resource TEXT NOT NULL,
	issued_at BLOB NOT NULL CHECK (length(issued_at) = 12),
	midnight BLOB NOT NULL CHECK (length(midnight) = 12 AND midnight > issued_at),
	grant_state TEXT NOT NULL,
	session_state TEXT NOT NULL,
	redeemed_at BLOB CHECK (length(redeemed_at) = 12 AND redeemed_at >= issued_at),
	deadline BLOB CHECK (length(deadline) = 12 AND deadline > redeemed_at AND deadline <= midnight),
	terminal_at BLOB CHECK (length(terminal_at) = 12),
	boot_id TEXT,
	boot_started INTEGER,
	boot_deadline INTEGER,
	clock_terminal TEXT CHECK (clock_terminal IN (`

const grantTableBody = `)),
	PRIMARY KEY (member, reward_day),
	CHECK (
		(boot_id IS NULL AND boot_started IS NULL AND boot_deadline IS NULL AND session_state <> 'active')
		OR (boot_id IS NOT NULL AND length(boot_id) = 36 AND boot_started IS NOT NULL AND boot_started >= 0
			AND boot_deadline IS NOT NULL AND boot_deadline > boot_started AND grant_state = 'redeemed')
	),
	CHECK (
		(grant_state = 'issued' AND session_state = 'none' AND
			redeemed_at IS NULL AND deadline IS NULL AND terminal_at IS NULL AND clock_terminal IS NULL)
		OR (grant_state = 'expired' AND session_state = 'none' AND
			redeemed_at IS NULL AND deadline IS NULL AND terminal_at IS NOT NULL AND terminal_at >= issued_at
			AND clock_terminal IS NULL)
		OR (grant_state = 'redeemed' AND redeemed_at IS NOT NULL AND deadline IS NOT NULL AND (
			(session_state = 'active' AND terminal_at IS NULL AND clock_terminal IS NULL)
			OR (session_state = 'expired' AND terminal_at IS NOT NULL AND (
				(clock_terminal IS NULL AND terminal_at >= redeemed_at)
				OR (clock_terminal IS 'elapsed' AND boot_id IS NOT NULL)
			))
			OR (session_state = 'forfeited' AND (
				(clock_terminal IS NULL AND terminal_at IS NOT NULL AND terminal_at >= redeemed_at AND terminal_at < deadline)
				OR (clock_terminal IS 'clock_fault' AND boot_id IS NOT NULL)
`

const grantTableEnd = `				OR (clock_terminal IS 'migration' AND boot_id IS NULL AND terminal_at IS NULL)
			))
		))
	)
) STRICT`

const grantsTable = grantTableStart + terminalKindsV2 + grantTableBody + grantTableEnd

const grantsTableV3 = grantTableStart + terminalKindsV3 + grantTableBody + `				OR (clock_terminal IS 'service_safety' AND boot_id IS NOT NULL AND terminal_at IS NULL)
` + grantTableEnd

const eventsTableStart = `CREATE TABLE lifecycle_events (
	member TEXT NOT NULL,
	reward_day TEXT NOT NULL,
	kind TEXT NOT NULL CHECK (kind IN ('issued', 'redeemed', 'grant_expired', 'session_expired', 'forfeited')),
	occurred_at BLOB CHECK (length(occurred_at) = 12),
	clock_terminal TEXT CHECK (clock_terminal IN (`

const eventsTableBody = `)),
	PRIMARY KEY (member, reward_day, kind),
	FOREIGN KEY (member, reward_day) REFERENCES grants (member, reward_day),
	CHECK (
		(clock_terminal IS NULL AND occurred_at IS NOT NULL)
		OR (clock_terminal IS 'elapsed' AND kind = 'session_expired' AND occurred_at IS NOT NULL)
		OR (clock_terminal IS 'clock_fault' AND kind = 'forfeited')
`

const eventsTableEnd = `		OR (clock_terminal IS 'migration' AND kind = 'forfeited' AND occurred_at IS NULL)
	)
) STRICT`

const eventsTable = eventsTableStart + terminalKindsV2 + eventsTableBody + eventsTableEnd

const eventsTableV3 = eventsTableStart + terminalKindsV3 + eventsTableBody + `		OR (clock_terminal IS 'service_safety' AND kind = 'forfeited' AND occurred_at IS NULL)
` + eventsTableEnd

const grantForwardTrigger = `CREATE TRIGGER grants_forward_only BEFORE UPDATE ON grants
WHEN NOT (
	NEW.member IS OLD.member AND NEW.reward_day IS OLD.reward_day AND NEW.resource IS OLD.resource AND
	NEW.issued_at IS OLD.issued_at AND NEW.midnight IS OLD.midnight AND (
		(OLD.grant_state = 'issued' AND (
			NEW.grant_state = 'expired' OR
			(NEW.grant_state = 'redeemed' AND NEW.session_state = 'active')
		))
		OR (OLD.session_state = 'active' AND NEW.grant_state = 'redeemed' AND
			NEW.session_state IN ('expired', 'forfeited') AND
			NEW.redeemed_at IS OLD.redeemed_at AND NEW.deadline IS OLD.deadline AND
			NEW.boot_id IS OLD.boot_id AND NEW.boot_started IS OLD.boot_started AND NEW.boot_deadline IS OLD.boot_deadline)
	)
)
BEGIN
	SELECT RAISE(ABORT, 'invalid grant transition');
END`

const grantUpdateAuditTrigger = `CREATE TRIGGER grants_audit_update AFTER UPDATE ON grants
BEGIN
	INSERT INTO lifecycle_events (member, reward_day, kind, occurred_at, clock_terminal)
	VALUES (NEW.member, NEW.reward_day,
		CASE
			WHEN NEW.grant_state = 'expired' THEN 'grant_expired'
			WHEN NEW.session_state = 'expired' THEN 'session_expired'
			WHEN NEW.session_state = 'forfeited' THEN 'forfeited'
			ELSE 'redeemed'
		END,
		CASE WHEN NEW.session_state = 'active' THEN NEW.redeemed_at ELSE NEW.terminal_at END,
		NEW.clock_terminal);
END`

const clockEventsTable = `CREATE TABLE clock_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL CHECK (kind IN ('migration', 'initialized', 'fault', 'recovered')),
	reason TEXT,
	wall BLOB CHECK (length(wall) = 12),
	boot_id TEXT CHECK (length(boot_id) = 36),
	boot_before INTEGER,
	boot_after INTEGER,
	CHECK (
		(wall IS NULL AND boot_id IS NULL AND boot_before IS NULL AND boot_after IS NULL)
		OR (wall IS NOT NULL AND boot_id IS NOT NULL AND boot_before IS NOT NULL AND boot_before >= 0
			AND boot_after IS NOT NULL AND boot_after >= boot_before AND boot_after - boot_before <= 1000000)
	),
	CHECK (
		(kind = 'fault' AND reason IS NOT NULL)
		OR (reason IS NULL AND (
			(kind = 'migration' AND wall IS NULL)
			OR (kind IN ('initialized', 'recovered') AND wall IS NOT NULL)
		))
	)
) STRICT`

const clockStateTable = `CREATE TABLE clock_state (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	event_id INTEGER REFERENCES clock_events (id),
	last_wall BLOB CHECK (length(last_wall) = 12),
	last_boot_id TEXT CHECK (length(last_boot_id) = 36),
	last_boot_before INTEGER,
	last_boot_after INTEGER,
	wall_high BLOB CHECK (length(wall_high) = 12),
	CHECK (
		(last_wall IS NULL AND last_boot_id IS NULL AND last_boot_before IS NULL AND last_boot_after IS NULL)
		OR (last_wall IS NOT NULL AND last_boot_id IS NOT NULL AND last_boot_before IS NOT NULL AND last_boot_before >= 0
			AND last_boot_after IS NOT NULL AND last_boot_after >= last_boot_before
			AND last_boot_after - last_boot_before <= 1000000)
	)
) STRICT`

var lifecycleGrantTriggers = []string{
	grantStartTrigger, grantDeleteTrigger, grantForwardTrigger, grantIssueAuditTrigger, grantUpdateAuditTrigger,
}

var lifecycleSchemaV2 = append([]string{
	policyTable, grantsTable, eventsTable, clockEventsTable, clockStateTable,
}, lifecycleGrantTriggers...)

var lifecycleSchemaV3 = append([]string{
	policyTable, grantsTableV3, eventsTableV3, clockEventsTable, clockStateTable, serviceEventsTable, serviceSafetyTable,
}, lifecycleGrantTriggers...)

var lifecycleSchemaV4 = append(append([]string{}, lifecycleSchemaV3...), registrySchema...)

const storageRecoveryEventsTable = `CREATE TABLE storage_recovery_events (
	id INTEGER PRIMARY KEY,
	copy_generation INTEGER NOT NULL CHECK (copy_generation > 0),
	safety_event_id INTEGER NOT NULL REFERENCES service_events (id)
) STRICT`

const consumptionFencesTable = `CREATE TABLE consumption_fences (
	member TEXT NOT NULL CHECK (length(member) > 0),
	reward_day TEXT NOT NULL CHECK (length(reward_day) > 0),
	recovery_event_id INTEGER NOT NULL REFERENCES storage_recovery_events (id),
	PRIMARY KEY (member, reward_day),
	FOREIGN KEY (member, reward_day) REFERENCES grants (member, reward_day)
) STRICT`

var storageRecoverySchema = []string{storageRecoveryEventsTable, consumptionFencesTable}
var lifecycleSchema = append(append([]string{}, lifecycleSchemaV4...), storageRecoverySchema...)
