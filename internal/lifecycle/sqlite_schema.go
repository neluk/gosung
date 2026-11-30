package lifecycle

const lifecycleSchemaVersion = 1

// Keep definitions here so the same schema can be installed and verified.
var lifecycleSchema = []string{
	`CREATE TABLE lifecycle_policy (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		identity TEXT NOT NULL
	) STRICT`,
	`CREATE TABLE grants (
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
	) STRICT`,
	`CREATE TABLE lifecycle_events (
		member TEXT NOT NULL,
		reward_day TEXT NOT NULL,
		kind TEXT NOT NULL CHECK (kind IN ('issued', 'redeemed', 'grant_expired', 'session_expired', 'forfeited')),
		occurred_at BLOB NOT NULL CHECK (length(occurred_at) = 12),
		PRIMARY KEY (member, reward_day, kind),
		FOREIGN KEY (member, reward_day) REFERENCES grants (member, reward_day)
	) STRICT`,
	`CREATE TRIGGER grants_start_issued BEFORE INSERT ON grants
	WHEN NEW.grant_state <> 'issued'
	BEGIN
		SELECT RAISE(ABORT, 'a grant must start issued');
	END`,
	`CREATE TRIGGER grants_keep_identity BEFORE DELETE ON grants
	BEGIN
		SELECT RAISE(ABORT, 'a grant cannot be deleted');
	END`,
	`CREATE TRIGGER grants_forward_only BEFORE UPDATE ON grants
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
	END`,
	`CREATE TRIGGER grants_audit_issue AFTER INSERT ON grants
	BEGIN
		INSERT INTO lifecycle_events (member, reward_day, kind, occurred_at)
		VALUES (NEW.member, NEW.reward_day, 'issued', NEW.issued_at);
	END`,
	`CREATE TRIGGER grants_audit_update AFTER UPDATE ON grants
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
	END`,
}
