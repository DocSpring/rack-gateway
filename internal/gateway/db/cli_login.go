package db

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// cliLoginLive restricts queries to CLI logins started within the last 10 minutes.
const cliLoginLive = "created_at > NOW() - INTERVAL '10 minutes'"

// Login clients: who started a login through the CLI login flow (see cli_login_states.client).
const (
	LoginClientCLI    = "cli"
	LoginClientMobile = "mobile"
)

// CLILoginState is a CLI login in progress. The state column is the gateway's own OAuth
// state for the Google leg; the CLI never needs it. The CLI is identified by its PKCE code
// challenge, its loopback redirect URI and its own state value.
type CLILoginState struct {
	State              string
	OAuthCodeVerifier  sql.NullString
	CLICodeChallenge   string
	CLIRedirectURI     string
	CLIState           string
	Client             string
	InitiatorIP        sql.NullString
	InitiatorDevice    sql.NullString
	BrowserBindingHash sql.NullString
	EnrollmentRequired bool
	LoginEmail         sql.NullString
	LoginName          sql.NullString
	MFAVerifiedAt      sql.NullTime
	// MFAExempt is set when the login was marked verified because its user needs no MFA challenge, not because a
	// factor was verified.
	MFAExempt   bool
	MFAMethodID sql.NullInt64
	LoginError  sql.NullString
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// NewCLILogin holds the values recorded when a CLI starts a login.
type NewCLILogin struct {
	State             string
	OAuthCodeVerifier string
	CLICodeChallenge  string
	CLIRedirectURI    string
	CLIState          string
	// Client is LoginClientCLI (the default) or LoginClientMobile.
	Client          string
	InitiatorIP     string
	InitiatorDevice string
}

const cliLoginColumns = `state, oauth_code_verifier, cli_code_challenge, cli_redirect_uri, cli_state, client,
               initiator_ip, initiator_device, browser_binding_hash, enrollment_required, login_email, login_name,
               mfa_verified_at, mfa_exempt, mfa_method_id, login_error, created_at, updated_at`

// CreateCLILoginState records a new CLI login and removes expired ones.
func (d *Database) CreateCLILoginState(login NewCLILogin) error {
	if err := d.DeleteExpiredCLILoginStates(); err != nil {
		return err
	}
	if login.Client == "" {
		login.Client = LoginClientCLI
	}
	_, err := d.exec(`
        INSERT INTO cli_login_states (
            state, oauth_code_verifier, cli_code_challenge, cli_redirect_uri, cli_state, client,
            initiator_ip, initiator_device, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())
    `,
		login.State,
		login.OAuthCodeVerifier,
		login.CLICodeChallenge,
		login.CLIRedirectURI,
		login.CLIState,
		login.Client,
		nullableString(login.InitiatorIP, 64),
		nullableString(login.InitiatorDevice, 64),
	)
	if err != nil {
		return fmt.Errorf("failed to store CLI login state: %w", err)
	}
	return nil
}

// BindCLILoginBrowser binds the login to the browser that completed the identity provider login and
// records who signed in. The gateway's own PKCE verifier is discarded once the exchange has succeeded.
// It only succeeds once per login, so a replayed callback cannot bind a second browser. Returns false
// when the login is unknown, expired or already bound.
func (d *Database) BindCLILoginBrowser(state, bindingHash, email, name string) (bool, error) {
	res, err := d.exec(`
        UPDATE cli_login_states
        SET browser_binding_hash = ?,
            login_email = ?,
            login_name = ?,
            oauth_code_verifier = NULL,
            updated_at = NOW()
        WHERE state = ? AND client = 'cli' AND browser_binding_hash IS NULL AND `+cliLoginLive,
		bindingHash, email, name, state)
	if err != nil {
		return false, fmt.Errorf("failed to bind CLI login browser: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to bind CLI login browser: %w", err)
	}
	return rows == 1, nil
}

// ErrCLILoginEnded is returned when a CLI login's MFA result is recorded after the login expired, failed or was
// canceled, or before a browser was bound to it. A failed or canceled login stays that way.
var ErrCLILoginEnded = errors.New("the CLI login has ended")

// MarkCLILoginVerified records that the CLI login verified a factor (methodID, when known).
func (d *Database) MarkCLILoginVerified(state string, methodID *int64) error {
	return d.markCLILoginMFA(state, methodID, false)
}

// MarkCLILoginExempt records that the CLI login needs no MFA challenge: its user has none enforced.
func (d *Database) MarkCLILoginExempt(state string) error {
	return d.markCLILoginMFA(state, nil, true)
}

func (d *Database) markCLILoginMFA(state string, methodID *int64, exempt bool) error {
	res, err := d.exec(`
        UPDATE cli_login_states
        SET mfa_verified_at = NOW(),
            mfa_exempt = ?,
            mfa_method_id = ?,
            updated_at = NOW()
        WHERE state = ? AND login_error IS NULL AND browser_binding_hash IS NOT NULL AND `+cliLoginLive,
		exempt, nullableInt64(methodID), state)
	if err != nil {
		return fmt.Errorf("failed to mark CLI login verified: %w", err)
	}
	return requireAffectedRow(res, ErrCLILoginEnded)
}

// MarkCLILoginEnrollmentRequired records that the user had no MFA factor when the login reached MFA,
// so a factor enrolled in the bound browser during this login may satisfy the login's MFA requirement.
func (d *Database) MarkCLILoginEnrollmentRequired(state string) error {
	_, err := d.exec(
		`UPDATE cli_login_states SET enrollment_required = TRUE, updated_at = NOW() WHERE state = ?`,
		state,
	)
	if err != nil {
		return fmt.Errorf("failed to mark CLI login enrollment required: %w", err)
	}
	return nil
}

// FailCLILoginState stores a terminal error for a CLI login attempt, and invalidates any login code it was issued:
// a failed or canceled login can't be completed.
func (d *Database) FailCLILoginState(state, reason string) error {
	_, err := d.exec(`
        UPDATE cli_login_states
        SET login_error = ?,
            login_code_hash = NULL,
            login_code_expires_at = NULL,
            updated_at = NOW()
        WHERE state = ?
    `, nullableString(reason, 255), state)
	if err != nil {
		return fmt.Errorf("failed to mark CLI login failed: %w", err)
	}
	return nil
}

// GetCLILoginState retrieves a live (unexpired) CLI login.
func (d *Database) GetCLILoginState(state string) (*CLILoginState, error) {
	row := d.queryRow(`SELECT `+cliLoginColumns+` FROM cli_login_states WHERE state = ? AND `+cliLoginLive, state)
	record, err := scanCLILoginState(row)
	if err != nil {
		return nil, fmt.Errorf("failed to get CLI login state: %w", err)
	}
	return record, nil
}

// SetCLILoginCode stores the hash of a single-use login code for a verified CLI login.
// The code is valid for two minutes and is issued at most once per login. Returns false when the
// login is not live, not verified, or already has a code.
func (d *Database) SetCLILoginCode(state, codeHash string) (bool, error) {
	res, err := d.exec(`
        UPDATE cli_login_states
        SET login_code_hash = ?,
            login_code_expires_at = NOW() + INTERVAL '2 minutes',
            updated_at = NOW()
        WHERE state = ? AND mfa_verified_at IS NOT NULL AND login_error IS NULL AND login_code_hash IS NULL
          AND `+cliLoginLive,
		codeHash, state)
	if err != nil {
		return false, fmt.Errorf("failed to store CLI login code: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to store CLI login code: %w", err)
	}
	return rows == 1, nil
}

// CompleteMobileLogin records who signed in to a mobile login and stores the hash of its single-use login code, valid
// for two minutes. A mobile login has no browser step: the code goes straight to the app, which redeems it with its
// PKCE code verifier. Returns false when the login isn't a live mobile login that nobody has signed in to yet.
func (d *Database) CompleteMobileLogin(state, email, name, codeHash string) (bool, error) {
	res, err := d.exec(`
        UPDATE cli_login_states
        SET login_email = ?,
            login_name = ?,
            oauth_code_verifier = NULL,
            login_code_hash = ?,
            login_code_expires_at = NOW() + INTERVAL '2 minutes',
            updated_at = NOW()
        WHERE state = ? AND client = 'mobile' AND login_email IS NULL AND login_error IS NULL AND `+cliLoginLive,
		email, name, codeHash, state)
	if err != nil {
		return false, fmt.Errorf("failed to complete mobile login: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to complete mobile login: %w", err)
	}
	return rows == 1, nil
}

// ConsumeCLILoginCode atomically deletes and returns the live login of the given client (LoginClientCLI or
// LoginClientMobile) holding the login code. Each code can be redeemed at most once, never once the login has failed,
// and only by the kind of client that started the login. Returns nil when no such login holds the code.
func (d *Database) ConsumeCLILoginCode(codeHash, client string) (*CLILoginState, error) {
	row := d.queryRow(`
        DELETE FROM cli_login_states
        WHERE login_code_hash = ? AND client = ? AND login_code_expires_at > NOW() AND login_error IS NULL
          AND `+cliLoginLive+`
        RETURNING `+cliLoginColumns, codeHash, client)
	record, err := scanCLILoginState(row)
	if err != nil {
		return nil, fmt.Errorf("failed to consume CLI login code: %w", err)
	}
	return record, nil
}

// DeleteExpiredCLILoginStates removes CLI logins older than the login time limit.
func (d *Database) DeleteExpiredCLILoginStates() error {
	if _, err := d.exec(`DELETE FROM cli_login_states WHERE NOT (` + cliLoginLive + `)`); err != nil {
		return fmt.Errorf("failed to delete expired CLI login states: %w", err)
	}
	return nil
}

func scanCLILoginState(row *sql.Row) (*CLILoginState, error) {
	var record CLILoginState
	err := row.Scan(
		&record.State,
		&record.OAuthCodeVerifier,
		&record.CLICodeChallenge,
		&record.CLIRedirectURI,
		&record.CLIState,
		&record.Client,
		&record.InitiatorIP,
		&record.InitiatorDevice,
		&record.BrowserBindingHash,
		&record.EnrollmentRequired,
		&record.LoginEmail,
		&record.LoginName,
		&record.MFAVerifiedAt,
		&record.MFAExempt,
		&record.MFAMethodID,
		&record.LoginError,
		&record.CreatedAt,
		&record.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &record, nil
}

func nullableInt64(v *int64) interface{} {
	if v == nil {
		return nil
	}
	return *v
}
