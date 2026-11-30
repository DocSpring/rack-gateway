package middleware

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/auth/mfa"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	"github.com/DocSpring/rack-gateway/internal/gateway/rbac"
)

// mfaTypeDeviceKey is the inline proof a phone sends: a device key's signature of a statement of the request
// (the session token followed by ".device_key.<base64 JSON>").
const mfaTypeDeviceKey = "device_key"

// deviceKeyProof is the inline proof's JSON: the challenge the statement came from and the key's signature of it.
type deviceKeyProof struct {
	ChallengeID string `json:"challenge_id"`
	Signature   string `json:"signature"`
}

// verifyDeviceKeyProof verifies a device key's signature for a route that needs MFA on every request. The signed
// statement names this route's action and its :id, so a signature authorizes this one request: it opens no step-up
// window and doesn't verify the session. On success the verified statement is on the context for the audit log
// (mfa.DeviceKeyStatementKey). On failure it answers the request.
func verifyDeviceKeyProof(c *gin.Context, mfaService MFAVerifier, database *db.Database, authUser *auth.User) bool {
	if !preconditionsMet(authUser, mfaService, database) {
		return false
	}
	user := loadUserOrAbort(c, database, authUser.Email)
	if user == nil {
		return false
	}
	spec, ok := rbac.LookupHTTPRoute(c.Request.Method, c.FullPath())
	target := strings.TrimSpace(c.Param("id"))
	if !ok || target == "" {
		refuseDeviceKey(c)
		return false
	}
	proof, signature, err := decodeDeviceKeyProof(authUser.MFAValue)
	if err != nil {
		return handleVerifyError(c, mfaTypeDeviceKey, err)
	}
	verified, err := mfaService.VerifyDeviceKeySignature(
		user,
		proof.ChallengeID,
		signature,
		spec.AuditName(c.Request.URL.Query()).Action,
		target,
		c.ClientIP(),
		c.GetHeader("User-Agent"),
		&authUser.Session.ID,
	)
	if errors.Is(err, mfa.ErrDeviceKeyAction) {
		refuseDeviceKey(c)
		return false
	}
	if err != nil {
		return handleVerifyError(c, mfaTypeDeviceKey, err)
	}
	c.Set(mfa.DeviceKeyStatementKey, verified)
	return true
}

func decodeDeviceKeyProof(encoded string) (*deviceKeyProof, []byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, nil, err
	}
	var proof deviceKeyProof
	if err := json.Unmarshal(raw, &proof); err != nil {
		return nil, nil, err
	}
	signature, err := base64.StdEncoding.DecodeString(proof.Signature)
	if err != nil {
		return nil, nil, err
	}
	if proof.ChallengeID == "" || len(signature) == 0 {
		return nil, nil, errors.New("device key proof needs challenge_id and signature")
	}
	return &proof, signature, nil
}

// refuseDeviceKey answers a device key proof sent where a device key can't sign: anything but the actions the key
// was enrolled for, including signing in and step-up.
func refuseDeviceKey(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error":   "device_key_not_accepted",
		"message": "A device key can only approve or reject deploys. Use your security key or authenticator app.",
	})
}
