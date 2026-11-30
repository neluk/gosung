package lifecycle

import (
	"database/sql"
	"errors"
)

type Resource struct {
	ID          string `json:"id"`
	AdapterUID  uint32 `json:"adapter_uid"`
	WatchdogUID uint32 `json:"watchdog_uid"`
}

var (
	ErrResourceConflict = errors.New("resource or identity binding conflicts")
	ErrAdapterDenied    = errors.New("resource is unknown or peer is not its adapter")
	errRegistryState    = errors.New("inconsistent resource registry")
)

const adminEventsTable = `CREATE TABLE admin_events (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	kind TEXT NOT NULL CHECK (kind IN ('enrolled', 'initialized', 'recovered', 'simulated_issue', 'revoked')),
	actor_uid INTEGER NOT NULL CHECK (actor_uid BETWEEN 0 AND 4294967294),
	resource TEXT,
	member TEXT,
	reward_day TEXT,
	adapter_uid INTEGER,
	watchdog_uid INTEGER,
	service_event_id INTEGER UNIQUE REFERENCES service_events (id),
	FOREIGN KEY (member, reward_day) REFERENCES grants (member, reward_day),
	CHECK (
		(kind = 'enrolled' AND resource IS NOT NULL AND member IS NULL AND reward_day IS NULL
			AND adapter_uid IS NOT NULL AND watchdog_uid IS NOT NULL AND service_event_id IS NULL)
		OR (kind IN ('initialized', 'recovered') AND resource IS NULL AND member IS NULL AND reward_day IS NULL
			AND adapter_uid IS NULL AND watchdog_uid IS NULL AND service_event_id IS NOT NULL)
		OR (kind IN ('simulated_issue', 'revoked') AND resource IS NOT NULL AND member IS NOT NULL AND reward_day IS NOT NULL
			AND adapter_uid IS NULL AND watchdog_uid IS NULL AND service_event_id IS NULL)
	)
) STRICT`

const resourceRegistryTable = `CREATE TABLE resource_registry (
	id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 128),
	adapter_uid INTEGER NOT NULL CHECK (adapter_uid BETWEEN 1 AND 4294967294),
	watchdog_uid INTEGER NOT NULL CHECK (watchdog_uid BETWEEN 1 AND 4294967294 AND watchdog_uid <> adapter_uid),
	event_id INTEGER NOT NULL UNIQUE REFERENCES admin_events (id)
) STRICT`

const uniqueGrantAdminEvent = `CREATE UNIQUE INDEX admin_grant_action ON admin_events (kind, member, reward_day)
	WHERE kind IN ('simulated_issue', 'revoked')`

var registrySchema = []string{adminEventsTable, resourceRegistryTable, uniqueGrantAdminEvent}

func (r Resource) valid() bool {
	return ValidResourceID(r.ID) && r.AdapterUID != 0 && r.WatchdogUID != 0 &&
		r.AdapterUID != ^uint32(0) && r.WatchdogUID != ^uint32(0) && r.AdapterUID != r.WatchdogUID
}

func ValidResourceID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i, c := range []byte(id) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if i == 0 || (c != '-' && c != '_' && c != '.' && c != ':') {
			return false
		}
	}
	return true
}

func loadResource(tx *sql.Tx, id string) (Resource, error) {
	resource := Resource{ID: id}
	var validAudit, rolesOverlap bool
	err := tx.QueryRow(`SELECT r.adapter_uid, r.watchdog_uid, EXISTS (
			SELECT 1 FROM admin_events a WHERE a.id = r.event_id AND a.kind = 'enrolled'
				AND a.resource = r.id AND a.adapter_uid = r.adapter_uid AND a.watchdog_uid = r.watchdog_uid),
			EXISTS (SELECT 1 FROM resource_registry other
				WHERE other.adapter_uid = r.watchdog_uid OR other.watchdog_uid = r.adapter_uid)
		FROM resource_registry r WHERE r.id = ?`, id).
		Scan(&resource.AdapterUID, &resource.WatchdogUID, &validAudit, &rolesOverlap)
	if err != nil {
		return Resource{}, err
	}
	if !resource.valid() || !validAudit || rolesOverlap {
		return Resource{}, errRegistryState
	}
	return resource, nil
}

func checkResource(tx *sql.Tx, id string, adapter *uint32) (decision, failure error) {
	resource, err := loadResource(tx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrAdapterDenied, nil
	}
	if err != nil {
		return nil, err
	}
	if adapter != nil && *adapter != resource.AdapterUID {
		return ErrAdapterDenied, nil
	}
	return nil, nil
}

func enrollResource(tx *sql.Tx, resource Resource, actor uint32) (decision, failure error) {
	existing, err := loadResource(tx, resource.ID)
	switch {
	case err == nil && existing == resource:
		return nil, nil
	case err == nil:
		return ErrResourceConflict, nil
	case !errors.Is(err, sql.ErrNoRows):
		return nil, err
	}
	var conflict bool
	err = tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM resource_registry WHERE adapter_uid = ? OR watchdog_uid = ?)`,
		resource.WatchdogUID, resource.AdapterUID).Scan(&conflict)
	if err != nil {
		return nil, err
	}
	if conflict {
		return ErrResourceConflict, nil
	}
	result, err := tx.Exec(`INSERT INTO admin_events (kind, actor_uid, resource, adapter_uid, watchdog_uid)
		VALUES ('enrolled', ?, ?, ?, ?)`, actor, resource.ID, resource.AdapterUID, resource.WatchdogUID)
	if err != nil {
		return nil, err
	}
	event, err := result.LastInsertId()
	if err != nil {
		return nil, err
	}
	_, err = tx.Exec("INSERT INTO resource_registry (id, adapter_uid, watchdog_uid, event_id) VALUES (?, ?, ?, ?)",
		resource.ID, resource.AdapterUID, resource.WatchdogUID, event)
	return nil, err
}

func verifyRegistry(tx *sql.Tx) error {
	rows, err := tx.Query("SELECT id FROM resource_registry")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		if _, err := loadResource(tx, id); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	var mismatch bool
	err = tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM admin_events a
		LEFT JOIN resource_registry r ON r.event_id = a.id
		LEFT JOIN service_events s ON s.id = a.service_event_id
		LEFT JOIN grants g ON g.member = a.member AND g.reward_day = a.reward_day
		WHERE (a.kind = 'enrolled' AND r.id IS NULL)
			OR (a.kind IN ('initialized', 'recovered') AND s.kind IS NOT a.kind)
			OR (a.kind IN ('simulated_issue', 'revoked') AND g.resource IS NOT a.resource)
			OR (a.kind = 'revoked' AND g.session_state NOT IN ('expired', 'forfeited')))`).Scan(&mismatch)
	if err != nil {
		return err
	}
	if mismatch {
		return errRegistryState
	}
	return nil
}

func auditGrantAction(tx *sql.Tx, action string, actor uint32, id GrantID) error {
	_, err := tx.Exec(`INSERT INTO admin_events (kind, actor_uid, resource, member, reward_day) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(kind, member, reward_day) WHERE kind IN ('simulated_issue', 'revoked') DO NOTHING`,
		action, actor, id.Resource, id.Member, rewardDay(memberDay{member: id.Member, day: id.Day}))
	return err
}
