package mfa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// Device key actions: what a device key may sign. Each one has a statement (deviceKeyStatements).
const (
	DeviceKeyActionApproveDeploy = "deploy_approval_request.approve"
	DeviceKeyActionRejectDeploy  = "deploy_approval_request.reject"
)

const maxDeviceKeyLabel = 100

// deviceKeyAllowedActions is what a new device key may sign: approving and rejecting deploys.
var deviceKeyAllowedActions = []string{DeviceKeyActionApproveDeploy, DeviceKeyActionRejectDeploy}

var (
	// ErrInvalidDeviceKey is an enrollment with a bad label, platform or public key.
	ErrInvalidDeviceKey = errors.New("invalid device key")
	// ErrDeviceKeysUnavailable is a gateway without a public URL, which every device key statement names.
	ErrDeviceKeysUnavailable = errors.New("device keys need the gateway's public URL to be configured")
)

// EnrollDeviceKey stores a phone's new key. The route needs a recent MFA step-up, which the phone's sign-in just did
// in the browser. publicKey is the key's DER SubjectPublicKeyInfo, base64-encoded; only P-256 keys are accepted, which
// is what the Secure Enclave and StrongBox make. sessionID is the phone's session.
func (s *Service) EnrollDeviceKey(
	user *db.User, sessionID *int64, label, platform, publicKey string,
) (*db.DeviceKey, error) {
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
	return s.db.CreateDeviceKey(db.NewDeviceKey{
		UserID:             user.ID,
		Label:              label,
		Platform:           platform,
		PublicKey:          der,
		AllowedActions:     deviceKeyAllowedActions,
		CreatedBySessionID: sessionID,
	})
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
