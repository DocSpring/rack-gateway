package db

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/lib/pq"
)

// maxDeviceKeyConfirmationFailures is how many wrong confirmation codes delete an unconfirmed device key.
const maxDeviceKeyConfirmationFailures = 5

var (
	// ErrDeviceKeyNotFound is a device key the user doesn't have, or an unconfirmed one that expired.
	ErrDeviceKeyNotFound = errors.New("device key not found")
	// ErrDeviceKeyExists is an enrollment of a public key that is already enrolled.
	ErrDeviceKeyExists = errors.New("device key is already enrolled")
	// ErrDeviceKeyConfirmed is a confirmation of a device key that is already confirmed.
	ErrDeviceKeyConfirmed = errors.New("device key is already confirmed")
	// ErrDeviceKeyCodeMismatch is a wrong confirmation code. The key stays unconfirmed, until too many wrong codes
	// delete it.
	ErrDeviceKeyCodeMismatch = errors.New("device key confirmation code is wrong")
	// ErrDeviceKeyChallengeNotFound is a challenge that is unknown, expired, used, or bound to another user, key,
	// action or target.
	ErrDeviceKeyChallengeNotFound = errors.New("device key challenge not found or expired")
)

// DeviceKey is a phone's hardware-backed signing key (see the device_keys migration).
type DeviceKey struct {
	ID                    int64      `json:"-"`
	PublicID              string     `json:"id"`
	UserID                int64      `json:"-"`
	Label                 string     `json:"label"`
	Platform              string     `json:"platform"`
	PublicKey             []byte     `json:"-"`
	AllowedActions        []string   `json:"allowed_actions"`
	CreatedAt             time.Time  `json:"created_at"                        ts_type:"string"`
	ConfirmationExpiresAt *time.Time `json:"confirmation_expires_at,omitempty" ts_type:"string | null"`
	ConfirmedAt           *time.Time `json:"confirmed_at,omitempty"            ts_type:"string | null"`
	LastUsedAt            *time.Time `json:"last_used_at,omitempty"            ts_type:"string | null"`
}

// NewDeviceKey is an unconfirmed device key to store.
type NewDeviceKey struct {
	UserID             int64
	Label              string
	Platform           string
	PublicKey          []byte
	AllowedActions     []string
	ConfirmationCode   string
	CreatedBySessionID *int64
	ConfirmWithin      time.Duration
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
	confirmation_expires_at, confirmed_at, last_used_at`

// CreateDeviceKey stores an unconfirmed device key. It replaces the user's other unconfirmed keys, so a user has at
// most one waiting for confirmation, and purges every unconfirmed key that expired.
func (d *Database) CreateDeviceKey(key NewDeviceKey) (*DeviceKey, error) {
	publicID, err := newRandomID("dk_")
	if err != nil {
		return nil, err
	}
	tx, err := d.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin device key enrollment: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := d.lockUserTx(tx, key.UserID); err != nil {
		return nil, err
	}
	if _, err := d.execTx(tx, `DELETE FROM device_keys WHERE confirmed_at IS NULL
		AND (confirmation_expires_at <= NOW() OR user_id = ?)`, key.UserID); err != nil {
		return nil, fmt.Errorf("failed to replace unconfirmed device keys: %w", err)
	}
	row := tx.QueryRow(d.rebind(`INSERT INTO device_keys
		(public_id, user_id, label, platform, public_key, allowed_actions, confirmation_code_hash,
		 created_by_session_id, confirmation_expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW() + make_interval(secs => ?))
		RETURNING `+deviceKeyColumns),
		publicID, key.UserID, key.Label, key.Platform, key.PublicKey, pq.Array(key.AllowedActions),
		hashDeviceKeyCode(key.ConfirmationCode), nullableInt64(key.CreatedBySessionID), key.ConfirmWithin.Seconds(),
	)
	created, err := scanDeviceKey(row)
	if isUniqueViolation(err) {
		return nil, ErrDeviceKeyExists
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit device key enrollment: %w", err)
	}
	return created, nil
}

// ListDeviceKeys returns the user's confirmed device keys and their unexpired unconfirmed one, newest first.
func (d *Database) ListDeviceKeys(userID int64) ([]*DeviceKey, error) {
	rows, err := d.query(`SELECT `+deviceKeyColumns+` FROM device_keys
		WHERE user_id = ? AND (confirmed_at IS NOT NULL OR confirmation_expires_at > NOW())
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

// GetConfirmedDeviceKey returns the user's confirmed device key with this public ID (ErrDeviceKeyNotFound if none).
func (d *Database) GetConfirmedDeviceKey(userID int64, publicID string) (*DeviceKey, error) {
	row := d.queryRow(`SELECT `+deviceKeyColumns+` FROM device_keys
		WHERE user_id = ? AND public_id = ? AND confirmed_at IS NOT NULL`, userID, publicID)
	return scanDeviceKey(row)
}

// ConfirmDeviceKey confirms the user's unconfirmed device key when code is the code the phone showed. A wrong code
// counts a failure (ErrDeviceKeyCodeMismatch), and the last allowed failure deletes the key.
func (d *Database) ConfirmDeviceKey(userID int64, publicID, code string) (*DeviceKey, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("failed to begin device key confirmation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := d.lockUserTx(tx, userID); err != nil {
		return nil, err
	}
	var id int64
	var storedHash sql.NullString
	var failures int
	var createdBySession sql.NullInt64
	err = tx.QueryRow(d.rebind(`SELECT id, confirmation_code_hash, failed_confirmations, created_by_session_id
		FROM device_keys
		WHERE user_id = ? AND public_id = ? AND (confirmed_at IS NOT NULL OR confirmation_expires_at > NOW())`),
		userID, publicID).Scan(&id, &storedHash, &failures, &createdBySession)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to load device key: %w", err)
	}
	if !storedHash.Valid {
		return nil, ErrDeviceKeyConfirmed
	}
	if subtle.ConstantTimeCompare([]byte(storedHash.String), []byte(hashDeviceKeyCode(code))) != 1 {
		if err := d.countDeviceKeyFailureTx(tx, id, failures+1); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("failed to commit device key confirmation: %w", err)
		}
		return nil, ErrDeviceKeyCodeMismatch
	}
	row := tx.QueryRow(d.rebind(`UPDATE device_keys SET confirmed_at = NOW(), confirmation_code_hash = NULL,
		confirmation_expires_at = NULL, failed_confirmations = 0 WHERE id = ? RETURNING `+deviceKeyColumns), id)
	key, err := scanDeviceKey(row)
	if err != nil {
		return nil, err
	}
	// The phone's mobile session, which enrolled the key, is verified by its confirmation.
	if createdBySession.Valid {
		if _, err := d.verifyMobileSessionTx(tx, createdBySession.Int64, userID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("failed to commit device key confirmation: %w", err)
	}
	return key, nil
}

// VerifyMobileSession marks the user's live mobile session MFA-verified, without a step-up window: its phone signed a
// statement with a confirmed device key. Returns false when it isn't the user's live mobile session.
func (d *Database) VerifyMobileSession(sessionID, userID int64) (bool, error) {
	tx, err := d.db.Begin()
	if err != nil {
		return false, fmt.Errorf("failed to begin mobile session verification: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	verified, err := d.verifyMobileSessionTx(tx, sessionID, userID)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to commit mobile session verification: %w", err)
	}
	return verified, nil
}

func (d *Database) verifyMobileSessionTx(tx *sql.Tx, sessionID, userID int64) (bool, error) {
	res, err := d.execTx(tx, `UPDATE user_sessions SET mfa_verified_at = NOW(), updated_at = NOW()
		WHERE id = ? AND user_id = ? AND channel = 'mobile' AND revoked_at IS NULL AND expires_at > NOW()`,
		sessionID, userID)
	if err != nil {
		return false, fmt.Errorf("failed to verify mobile session: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to verify mobile session: %w", err)
	}
	return rows == 1, nil
}

func (d *Database) countDeviceKeyFailureTx(tx *sql.Tx, id int64, failures int) error {
	var err error
	if failures >= maxDeviceKeyConfirmationFailures {
		_, err = d.execTx(tx, "DELETE FROM device_keys WHERE id = ?", id)
	} else {
		_, err = d.execTx(tx, "UPDATE device_keys SET failed_confirmations = ? WHERE id = ?", failures, id)
	}
	if err != nil {
		return fmt.Errorf("failed to record a wrong device key confirmation code: %w", err)
	}
	return nil
}

// DeleteDeviceKey deletes one of the user's device keys, confirmed or not, with its challenges.
func (d *Database) DeleteDeviceKey(userID int64, publicID string) (*DeviceKey, error) {
	row := d.queryRow(`DELETE FROM device_keys WHERE user_id = ? AND public_id = ? RETURNING `+deviceKeyColumns,
		userID, publicID)
	return scanDeviceKey(row)
}

// CreateDeviceKeyChallenge stores a challenge for a confirmed device key and returns its ID. Expired challenges are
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
// target, with its device key, which must still be confirmed. A challenge is used up even when its key was deleted.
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
	row := d.queryRow(`SELECT `+deviceKeyColumns+` FROM device_keys
		WHERE id = ? AND user_id = ? AND confirmed_at IS NOT NULL`, challenge.DeviceKeyID, userID)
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
	var expires, confirmed, lastUsed sql.NullTime
	err := row.Scan(&key.ID, &key.PublicID, &key.UserID, &key.Label, &key.Platform, &key.PublicKey,
		pq.Array(&key.AllowedActions), &key.CreatedAt, &expires, &confirmed, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrDeviceKeyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read device key: %w", err)
	}
	key.ConfirmationExpiresAt = nullTimePtr(expires)
	key.ConfirmedAt = nullTimePtr(confirmed)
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

func hashDeviceKeyCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}
