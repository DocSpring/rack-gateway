package mfa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// Device key actions: what a confirmed device key may sign. Each one has a statement (deviceKeyStatements).
const (
	DeviceKeyActionApproveDeploy = "deploy_approval_request.approve"
	DeviceKeyActionRejectDeploy  = "deploy_approval_request.reject"
	// DeviceKeyActionVerifyMobileSession verifies MFA for the phone's own mobile session, which can then read deploy
	// approval requests. Approving or rejecting one still needs a signature of its own.
	DeviceKeyActionVerifyMobileSession = "mobile_session.verify"
)

const (
	// deviceKeyConfirmWithin is how long a phone's new key waits for the person to confirm it in the web UI.
	deviceKeyConfirmWithin = 15 * time.Minute
	// deviceKeyCodeAlphabet leaves out characters that read alike (0/O, 1/I/L).
	deviceKeyCodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	deviceKeyCodeLength   = 8
	maxDeviceKeyLabel     = 100
)

// deviceKeyAllowedActions is what a new device key may sign: approving and rejecting deploys, and verifying its
// phone's mobile session.
var deviceKeyAllowedActions = []string{
	DeviceKeyActionApproveDeploy, DeviceKeyActionRejectDeploy, DeviceKeyActionVerifyMobileSession,
}

var (
	// ErrInvalidDeviceKey is an enrollment with a bad label, platform or public key.
	ErrInvalidDeviceKey = errors.New("invalid device key")
	// ErrDeviceKeysUnavailable is a gateway without a public URL, which every device key statement names.
	ErrDeviceKeysUnavailable = errors.New("device keys need the gateway's public URL to be configured")
)

// DeviceKeyEnrollment is a phone's new, unconfirmed key and the code the phone shows the person.
type DeviceKeyEnrollment struct {
	Key              *db.DeviceKey
	ConfirmationCode string
}

// EnrollDeviceKey stores a phone's new key, unconfirmed, and returns the code the phone shows. publicKey is the
// key's DER SubjectPublicKeyInfo, base64-encoded; only P-256 keys are accepted, which is what the Secure Enclave and
// StrongBox make. sessionID is the phone's session.
func (s *Service) EnrollDeviceKey(
	user *db.User, sessionID *int64, label, platform, publicKey string,
) (*DeviceKeyEnrollment, error) {
	if user == nil {
		return nil, fmt.Errorf("user required")
	}
	if s.origin == "" {
		return nil, ErrDeviceKeysUnavailable
	}
	label = strings.TrimSpace(label)
	if label == "" || utf8.RuneCountInString(label) > maxDeviceKeyLabel {
		return nil, fmt.Errorf("%w: the label must be 1 to %d characters", ErrInvalidDeviceKey, maxDeviceKeyLabel)
	}
	if platform != "ios" && platform != "android" {
		return nil, fmt.Errorf("%w: platform must be ios or android", ErrInvalidDeviceKey)
	}
	der, err := parseDeviceKeyPublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	code, err := newDeviceKeyCode()
	if err != nil {
		return nil, err
	}
	key, err := s.db.CreateDeviceKey(db.NewDeviceKey{
		UserID:             user.ID,
		Label:              label,
		Platform:           platform,
		PublicKey:          der,
		AllowedActions:     deviceKeyAllowedActions,
		ConfirmationCode:   code,
		CreatedBySessionID: sessionID,
		ConfirmWithin:      deviceKeyConfirmWithin,
	})
	if err != nil {
		return nil, err
	}
	return &DeviceKeyEnrollment{Key: key, ConfirmationCode: formatDeviceKeyCode(code)}, nil
}

// ConfirmDeviceKey confirms the user's unconfirmed device key with the code the phone showed. The caller has
// already verified one of the user's MFA factors on this request.
func (s *Service) ConfirmDeviceKey(user *db.User, publicID, code string) (*db.DeviceKey, error) {
	if user == nil {
		return nil, fmt.Errorf("user required")
	}
	return s.db.ConfirmDeviceKey(user.ID, strings.TrimSpace(publicID), normalizeDeviceKeyCode(code))
}

// parseDeviceKeyPublicKey decodes a base64 DER SubjectPublicKeyInfo and checks that it is an ECDSA P-256 key.
func parseDeviceKeyPublicKey(encoded string) ([]byte, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("%w: the public key must be base64", ErrInvalidDeviceKey)
	}
	if _, err := deviceKeyECDSA(der); err != nil {
		return nil, err
	}
	return der, nil
}

// deviceKeyECDSA parses a stored or submitted device key as an ECDSA P-256 public key.
func deviceKeyECDSA(der []byte) (*ecdsa.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%w: the public key must be a DER SubjectPublicKeyInfo", ErrInvalidDeviceKey)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: the public key must be an ECDSA P-256 key", ErrInvalidDeviceKey)
	}
	return key, nil
}

func newDeviceKeyCode() (string, error) {
	alphabet := big.NewInt(int64(len(deviceKeyCodeAlphabet)))
	var b strings.Builder
	for range deviceKeyCodeLength {
		n, err := rand.Int(rand.Reader, alphabet)
		if err != nil {
			return "", fmt.Errorf("failed to generate a device key confirmation code: %w", err)
		}
		b.WriteByte(deviceKeyCodeAlphabet[n.Int64()])
	}
	return b.String(), nil
}

// formatDeviceKeyCode shows a code in two groups of four, as the phone displays it.
func formatDeviceKeyCode(code string) string {
	return code[:4] + "-" + code[4:]
}

// normalizeDeviceKeyCode accepts a typed code in any case, with or without spaces and dashes.
func normalizeDeviceKeyCode(code string) string {
	return strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, strings.ToUpper(strings.TrimSpace(code)))
}
