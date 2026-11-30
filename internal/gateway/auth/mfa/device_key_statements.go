package mfa

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// deviceKeyChallengeTTL is how long the phone has to show a statement, get Face ID and send the signature.
const deviceKeyChallengeTTL = 5 * time.Minute

// deviceKeyStatementVersion is the statement format's version. A change to Statement or to an action's details is
// a new version.
const deviceKeyStatementVersion = 1

var (
	// ErrDeviceKeyAction is an action this device key may not sign, or one with no statement.
	ErrDeviceKeyAction = errors.New("this device key can't sign this action")
	// ErrDeviceKeySignature is a signature that doesn't verify, or a statement whose target changed since it was
	// issued.
	ErrDeviceKeySignature = errors.New("device key signature verification failed")
)

// Statement is what a device key signs: one action on one target, as the phone showed it to the person. Its JSON
// encoding (fields in this order) is the exact byte string signed.
type Statement struct {
	Version   int    `json:"v"`
	Gateway   string `json:"gateway"`
	Action    string `json:"action"`
	Target    string `json:"target"`
	Approver  string `json:"approver"`
	DeviceKey string `json:"device_key"`
	Details   any    `json:"details"`
	Nonce     string `json:"nonce"`
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
}

// DeployApprovalDetails describes a deploy approval request in a statement: what the person approves or rejects.
type DeployApprovalDetails struct {
	App         string `json:"app"`
	Commit      string `json:"commit"`
	Branch      string `json:"branch"`
	PullRequest string `json:"pull_request"`
	Message     string `json:"message"`
	RequestedBy string `json:"requested_by"`
	CIToken     string `json:"ci_token"`
	RequestedAt string `json:"requested_at"`
}

// deviceKeyStatements describe each action's target. The target is the route's :id.
var deviceKeyStatements = map[string]func(*db.Database, string) (any, error){
	DeviceKeyActionApproveDeploy:       describeDeployApproval,
	DeviceKeyActionRejectDeploy:        describeDeployApproval,
	DeviceKeyActionVerifyMobileSession: describeMobileSession,
}

// MobileSessionDetails describes the mobile session a statement verifies: the sign-in the person confirms.
type MobileSessionDetails struct {
	DeviceName string `json:"device_name"`
	IPAddress  string `json:"ip_address"`
	UserAgent  string `json:"user_agent"`
	SignedInAt string `json:"signed_in_at"`
}

// describeMobileSession describes a live mobile session by its ID.
func describeMobileSession(database *db.Database, target string) (any, error) {
	id, err := strconv.ParseInt(target, 10, 64)
	if err != nil {
		return nil, ErrDeviceKeyAction
	}
	session, err := database.GetSessionByID(id)
	if err != nil {
		return nil, err
	}
	if session == nil || session.Channel != db.LoginClientMobile || session.RevokedAt != nil {
		return nil, ErrDeviceKeyAction
	}
	return MobileSessionDetails{
		DeviceName: session.DeviceName,
		IPAddress:  session.IPAddress,
		UserAgent:  session.UserAgent,
		SignedInAt: session.CreatedAt.UTC().Format(time.RFC3339),
	}, nil
}

func describeDeployApproval(database *db.Database, publicID string) (any, error) {
	request, err := database.GetDeployApprovalRequestByPublicID(publicID)
	if err != nil {
		return nil, err
	}
	requestedBy := request.CreatedByEmail
	if requestedBy == "" {
		requestedBy = request.CreatedByAPITokenName
	}
	return DeployApprovalDetails{
		App:         request.App,
		Commit:      request.GitCommitHash,
		Branch:      request.GitBranch,
		PullRequest: request.PrURL,
		Message:     request.Message,
		RequestedBy: requestedBy,
		CIToken:     request.TargetAPITokenName,
		RequestedAt: request.CreatedAt.UTC().Format(time.RFC3339),
	}, nil
}

// DeviceKeyChallenge is a statement for the phone to show and sign.
type DeviceKeyChallenge struct {
	ID        string
	Statement []byte
	ExpiresAt time.Time
}

// StartDeviceKeyChallenge builds the statement for the user's device key to sign for action on target, and stores
// it as a single-use challenge.
func (s *Service) StartDeviceKeyChallenge(
	user *db.User, deviceKeyID, action, target string,
) (*DeviceKeyChallenge, error) {
	if user == nil {
		return nil, fmt.Errorf("user required")
	}
	if s.origin == "" {
		return nil, ErrDeviceKeysUnavailable
	}
	key, err := s.db.GetConfirmedDeviceKey(user.ID, deviceKeyID)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(key.AllowedActions, action) {
		return nil, ErrDeviceKeyAction
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate a device key nonce: %w", err)
	}
	issued := s.now().UTC().Truncate(time.Second)
	expires := issued.Add(deviceKeyChallengeTTL)
	statement, err := s.buildStatement(user, key, action, target, Statement{
		Nonce:     base64.RawURLEncoding.EncodeToString(nonce),
		IssuedAt:  issued.Format(time.RFC3339),
		ExpiresAt: expires.Format(time.RFC3339),
	})
	if err != nil {
		return nil, err
	}
	id, err := s.db.CreateDeviceKeyChallenge(db.DeviceKeyChallenge{
		DeviceKeyID: key.ID, UserID: user.ID, Action: action, Target: target, Statement: statement,
	}, deviceKeyChallengeTTL)
	if err != nil {
		return nil, err
	}
	return &DeviceKeyChallenge{ID: id, Statement: statement, ExpiresAt: expires}, nil
}

// buildStatement encodes the statement for action on target as it is now. stamp carries the nonce and times.
func (s *Service) buildStatement(
	user *db.User, key *db.DeviceKey, action, target string, stamp Statement,
) ([]byte, error) {
	describe, ok := deviceKeyStatements[action]
	if !ok {
		return nil, ErrDeviceKeyAction
	}
	details, err := describe(s.db, target)
	if err != nil {
		return nil, err
	}
	statement := Statement{
		Version:   deviceKeyStatementVersion,
		Gateway:   s.origin,
		Action:    action,
		Target:    target,
		Approver:  user.Email,
		DeviceKey: key.PublicID,
		Details:   details,
		Nonce:     stamp.Nonce,
		IssuedAt:  stamp.IssuedAt,
		ExpiresAt: stamp.ExpiresAt,
	}
	encoded, err := json.Marshal(statement)
	if err != nil {
		return nil, fmt.Errorf("failed to encode device key statement: %w", err)
	}
	return encoded, nil
}

// DeviceKeyStatementKey is the request context key (gin) of the VerifiedDeviceKeyStatement that authorized the
// request, for its audit entry.
const DeviceKeyStatementKey = "device_key_statement"

// VerifiedDeviceKeyStatement is a signed statement the gateway accepted, for the audit log.
type VerifiedDeviceKeyStatement struct {
	Key       *db.DeviceKey
	Statement []byte
	Signature []byte
}

// VerifyDeviceKeySignature checks a device key's signature of a challenge for action on target. A challenge bound
// to this user, action and target is used up whatever the outcome. The signature is ECDSA P-256 over SHA-256 of the
// statement, ASN.1 DER encoded (what the Secure Enclave and Android Keystore produce). The statement is built again
// from the target as it is now, and a target that changed since the phone showed it is refused. Failures count
// toward an attempt limit of their own, like each kind of MFA factor's. A device key is never an MFA factor: a
// verified signature authorizes the one action it names (an approval, or verifying its phone's mobile session).
func (s *Service) VerifyDeviceKeySignature(
	user *db.User, challengeID string, signature []byte, action, target, ipAddress, userAgent string,
	sessionID *int64,
) (*VerifiedDeviceKeyStatement, error) {
	if user == nil {
		return nil, fmt.Errorf("user required")
	}
	attempt, err := s.reserveAttempt(db.MFAMethodTypeDeviceKey, user.ID, ipAddress, userAgent, sessionID)
	if err != nil {
		return nil, err
	}
	defer attempt.finishUnlessDone()

	challenge, key, err := s.db.ConsumeDeviceKeyChallenge(challengeID, user.ID, action, target)
	if err != nil {
		attempt.finish(nil, false, "invalid_challenge")
		return nil, err
	}
	if reason, err := s.checkDeviceKeySignature(user, key, challenge, signature); err != nil {
		attempt.finish(nil, false, reason)
		return nil, err
	}
	if err := s.db.TouchDeviceKey(key.ID, s.now()); err != nil {
		return nil, err
	}
	attempt.finish(nil, true, "")
	return &VerifiedDeviceKeyStatement{Key: key, Statement: challenge.Statement, Signature: signature}, nil
}

// checkDeviceKeySignature verifies the signature and that the statement still describes its target. It returns the
// attempt's failure reason with the error.
func (s *Service) checkDeviceKeySignature(
	user *db.User, key *db.DeviceKey, challenge *db.DeviceKeyChallenge, signature []byte,
) (string, error) {
	if !slices.Contains(key.AllowedActions, challenge.Action) {
		return "action_not_allowed", ErrDeviceKeyAction
	}
	publicKey, err := deviceKeyECDSA(key.PublicKey)
	if err != nil {
		return "invalid_key", err
	}
	digest := sha256.Sum256(challenge.Statement)
	if !ecdsa.VerifyASN1(publicKey, digest[:], signature) {
		return "validation_failed", ErrDeviceKeySignature
	}
	var stamp Statement
	if err := json.Unmarshal(challenge.Statement, &stamp); err != nil {
		return "invalid_statement", fmt.Errorf("failed to decode device key statement: %w", err)
	}
	current, err := s.buildStatement(user, key, challenge.Action, challenge.Target, stamp)
	if err != nil {
		return "target_unavailable", err
	}
	if !bytes.Equal(current, challenge.Statement) {
		return "target_changed", fmt.Errorf("%w: the request changed after the phone showed it", ErrDeviceKeySignature)
	}
	return "", nil
}
