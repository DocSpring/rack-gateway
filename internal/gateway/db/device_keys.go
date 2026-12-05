package db

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"
)

var (
	// ErrDeviceKeyNotFound is a device key the user doesn't have.
	ErrDeviceKeyNotFound = errors.New("device key not found")
	// ErrDeviceKeyExists is an enrollment of a public key that is already enrolled.
	ErrDeviceKeyExists = errors.New("device key is already enrolled")
	// ErrDeviceKeyChallengeNotFound is a challenge that is unknown, expired, used, or bound to another user, key,
	// action or target.
	ErrDeviceKeyChallengeNotFound = errors.New("device key challenge not found or expired")
)

// DeviceKey is a phone's hardware-backed signing key (see the device_keys migration).
type DeviceKey struct {
	ID             int64      `json:"-"`
	PublicID       string     `json:"id"`
	UserID         int64      `json:"-"`
	Label          string     `json:"label"`
	Platform       string     `json:"platform"`
	PublicKey      []byte     `json:"-"`
	AllowedActions []string   `json:"allowed_actions"`
	CreatedAt      time.Time  `json:"created_at"             ts_type:"string"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty" ts_type:"string | null"`
}

// NewDeviceKey is a device key to store.
type NewDeviceKey struct {
	UserID             int64
	Label              string
	Platform           string
	PublicKey          []byte
	AllowedActions     []string
	CreatedBySessionID *int64
}

// DeviceKeyChallenge is a statement a device key is to sign, bound to the key, the action and its target.
type DeviceKeyChallenge struct {
	ID          string
	DeviceKeyID int64
	UserID      int64
	Action      string
	Target      string
	Statement   []byte
}

const deviceKeyColumns = `id, public_id, user_id, label, platform, public_key, allowed_actions, created_at,
	last_used_at`

// CreateDeviceKey stores a device key. The caller has checked the session verified MFA just now.
func (d *Database) CreateDeviceKey(key NewDeviceKey) (*DeviceKey, error) {
	publicID, err := newRandomID("dk_")
	if err != nil {
		return nil, err
	}
	row := d.queryRow(`INSERT INTO device_keys
		(public_id, user_id, label, platform, public_key, allowed_actions, created_by_session_id)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		RETURNING `+deviceKeyColumns,
		publicID, key.UserID, key.Label, key.Platform, key.PublicKey, pq.Array(key.AllowedActions),
		nullableInt64(key.CreatedBySessionID),
	)
	created, err := scanDeviceKey(row)
	if isUniqueViolation(err) {
		return nil, ErrDeviceKeyExists
	}
	return created, err
}

// ListDeviceKeys returns the user's device keys, newest first.
func (d *Database) ListDeviceKeys(userID int64) ([]*DeviceKey, error) {
	rows, err := d.query(`SELECT `+deviceKeyColumns+` FROM device_keys WHERE user_id = ?
		ORDER BY created_at DESC, id DESC`, userID)
	if err != nil {
		return nil, fmt.Errorf("failed to list device keys: %w", err)
	}
	defer func() { _ = rows.Close() }()

	keys := []*DeviceKey{}
	for rows.Next() {
		key, err := scanDeviceKey(rows)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to list device keys: %w", err)
	}
	return keys, nil
}

// GetDeviceKey returns the user's device key with this public ID (ErrDeviceKeyNotFound if none).
func (d *Database) GetDeviceKey(userID int64, publicID string) (*DeviceKey, error) {
	row := d.queryRow(`SELECT `+deviceKeyColumns+` FROM device_keys WHERE user_id = ? AND public_id = ?`,
		userID, publicID)
	return scanDeviceKey(row)
}

// DeleteDeviceKey deletes one of the user's device keys, with its challenges.
func (d *Database) DeleteDeviceKey(userID int64, publicID string) (*DeviceKey, error) {
	row := d.queryRow(`DELETE FROM device_keys WHERE user_id = ? AND public_id = ? RETURNING `+deviceKeyColumns,
		userID, publicID)
	return scanDeviceKey(row)
}

// CreateDeviceKeyChallenge stores a challenge for a device key and returns its ID. Expired challenges are
// purged.
func (d *Database) CreateDeviceKeyChallenge(challenge DeviceKeyChallenge, ttl time.Duration) (string, error) {
	id, err := newRandomID("dkc_")
	if err != nil {
		return "", err
	}
	if _, err := d.exec("DELETE FROM device_key_challenges WHERE expires_at <= NOW()"); err != nil {
		return "", fmt.Errorf("failed to purge expired device key challenges: %w", err)
	}
	_, err = d.exec(`INSERT INTO device_key_challenges
		(id, device_key_id, user_id, action, target, statement, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, NOW() + make_interval(secs => ?))`,
		id, challenge.DeviceKeyID, challenge.UserID, challenge.Action, challenge.Target, challenge.Statement,
		ttl.Seconds())
	if err != nil {
		return "", fmt.Errorf("failed to store device key challenge: %w", err)
	}
	return id, nil
}

// ConsumeDeviceKeyChallenge atomically deletes and returns an unexpired challenge of the user's for this action and
// target, with its device key, which must still exist. A challenge is used up even when its key was deleted.
func (d *Database) ConsumeDeviceKeyChallenge(
	id string, userID int64, action, target string,
) (*DeviceKeyChallenge, *DeviceKey, error) {
	challenge := DeviceKeyChallenge{UserID: userID, Action: action, Target: target}
	err := d.queryRow(`DELETE FROM device_key_challenges
		WHERE id = ? AND user_id = ? AND action = ? AND target = ? AND expires_at > NOW()
		RETURNING id, device_key_id, statement`, id, userID, action, target,
	).Scan(&challenge.ID, &challenge.DeviceKeyID, &challenge.Statement)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, ErrDeviceKeyChallengeNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("failed to consume device key challenge: %w", err)
	}
	row := d.queryRow(`SELECT `+deviceKeyColumns+` FROM device_keys WHERE id = ? AND user_id = ?`,
		challenge.DeviceKeyID, userID)
	key, err := scanDeviceKey(row)
	if err != nil {
		return nil, nil, err
	}
	return &challenge, key, nil
}

// TouchDeviceKey records that the device key just signed an action.
func (d *Database) TouchDeviceKey(id int64, at time.Time) error {
	if _, err := d.exec("UPDATE device_keys SET last_used_at = ? WHERE id = ?", at, id); err != nil {
		return fmt.Errorf("failed to update device key last use: %w", err)
	}
	return nil
}

func scanDeviceKey(row rowScanner) (*DeviceKey, error) {
	var key DeviceKey
	var lastUsed sql.NullTime
	err := row.Scan(&key.ID, &key.PublicID, &key.UserID, &key.Label, &key.Platform, &key.PublicKey,
		pq.Array(&key.AllowedActions), &key.CreatedAt, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read device key: %w", err)
	}
	key.LastUsedAt = nullTimePtr(lastUsed)
	return &key, nil
}

func nullTimePtr(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}
