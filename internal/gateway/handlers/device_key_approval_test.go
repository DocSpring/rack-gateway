package handlers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/auth/mfa"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	"github.com/DocSpring/rack-gateway/internal/gateway/middleware"
	"github.com/DocSpring/rack-gateway/internal/gateway/testutil/dbtest"
)

const approveRoute = "/api/v1/deploy-approval-requests/:id/approve"

type deviceKeyApprovalFixture struct {
	*deployApprovalMFATestFixture
	database *db.Database
	private  *ecdsa.PrivateKey
	key      *db.DeviceKey
}

func newDeviceKeyApprovalFixture(t *testing.T) *deviceKeyApprovalFixture {
	t.Helper()
	gin.SetMode(gin.TestMode)
	database := dbtest.NewDatabase(t)
	base := setupDeployApprovalMFATest(t, database)
	var err error
	base.mfaService, err = mfa.NewService(
		database, "Test", nil, []byte("test-pepper"), "", "", "gateway.example.com", "https://gateway.example.com", nil,
	)
	require.NoError(t, err)

	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	require.NoError(t, err)
	enrollment, err := base.mfaService.EnrollDeviceKey(
		base.admin, nil, "Test iPhone", "ios", base64.StdEncoding.EncodeToString(der),
	)
	require.NoError(t, err)
	key, err := base.mfaService.ConfirmDeviceKey(base.admin, enrollment.Key.PublicID, enrollment.ConfirmationCode)
	require.NoError(t, err)
	return &deviceKeyApprovalFixture{deployApprovalMFATestFixture: base, database: database, private: private, key: key}
}

func (f *deviceKeyApprovalFixture) pendingRequest(t *testing.T) *db.DeployApprovalRequest {
	t.Helper()
	commit := make([]byte, 20)
	_, err := rand.Read(commit)
	require.NoError(t, err)
	request, err := f.database.CreateDeployApprovalRequest(
		"Deploy from the phone", "web", hex.EncodeToString(commit), "main", "", []byte("{}"),
		f.admin.ID, nil, f.apiToken.ID,
	)
	require.NoError(t, err)
	return request
}

// proof gets a statement for action on the request, signs it with the phone's key and encodes the inline proof.
func (f *deviceKeyApprovalFixture) proof(t *testing.T, action string, request *db.DeployApprovalRequest) string {
	t.Helper()
	challenge, err := f.mfaService.StartDeviceKeyChallenge(f.admin, f.key.PublicID, action, request.PublicID)
	require.NoError(t, err)
	digest := sha256.Sum256(challenge.Statement)
	signature, err := ecdsa.SignASN1(rand.Reader, f.private, digest[:])
	require.NoError(t, err)
	proof, err := json.Marshal(map[string]string{
		"challenge_id": challenge.ID,
		"signature":    base64.StdEncoding.EncodeToString(signature),
	})
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(proof)
}

// call sends the request through the MFA middleware to handler as the admin's MFA-verified session, with the device
// key proof as its inline MFA.
func (f *deviceKeyApprovalFixture) call(
	t *testing.T, method, pattern, path, proof string, handler gin.HandlerFunc,
) (*httptest.ResponseRecorder, *db.UserSession) {
	t.Helper()
	_, session, err := f.sessionManager.CreateSession(f.admin, auth.SessionMetadata{Channel: "cli"})
	require.NoError(t, err)
	verified := time.Now().Add(-time.Hour)
	session.MFAVerifiedAt = &verified

	router := gin.New()
	router.Handle(method, pattern, func(c *gin.Context) {
		authUser := &auth.User{
			Email:    f.admin.Email,
			Name:     f.admin.Name,
			Roles:    f.admin.Roles,
			Session:  session,
			MFAType:  "device_key",
			MFAValue: proof,
		}
		c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), auth.UserContextKey, authUser))
		c.Set("user_email", f.admin.Email)
		c.Set("user_name", f.admin.Name)
		c.Next()
	}, middleware.EnforceMFARequirements(f.mfaService, f.database, f.mfaSettings), handler)

	w := httptest.NewRecorder()
	req, err := http.NewRequest(method, path, bytes.NewReader([]byte("{}")))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(w, req)
	return w, session
}

func (f *deviceKeyApprovalFixture) approve(
	t *testing.T, request *db.DeployApprovalRequest, proof string,
) (*httptest.ResponseRecorder, *db.UserSession) {
	t.Helper()
	path := "/api/v1/deploy-approval-requests/" + request.PublicID + "/approve"
	return f.call(t, http.MethodPost, approveRoute, path, proof, f.handler.ApproveDeployApprovalRequest)
}

func TestADeviceKeyApprovesADeploy(t *testing.T) {
	f := newDeviceKeyApprovalFixture(t)
	request := f.pendingRequest(t)

	w, session := f.approve(t, request, f.proof(t, mfa.DeviceKeyActionApproveDeploy, request))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	approved, err := f.database.GetDeployApprovalRequestByPublicID(request.PublicID)
	require.NoError(t, err)
	require.Equal(t, db.DeployApprovalRequestStatusApproved, approved.Status)
	require.Nil(t, session.RecentStepUpAt, "a device key opens no step-up window")

	// The audit entry carries the signed statement, which verifies with the recorded key alone
	logs, err := f.database.GetAuditLogs(f.admin.Email, time.Time{}, 20)
	require.NoError(t, err)
	var details map[string]string
	for _, entry := range logs {
		if entry.Action == "deploy_approval_request.approve" {
			require.NoError(t, json.Unmarshal([]byte(entry.Details), &details))
		}
	}
	require.Equal(t, "device_key", details["mfa_method"])
	require.Equal(t, f.key.PublicID, details["device_key"])
	publicDER, err := base64.StdEncoding.DecodeString(details["device_key_public"])
	require.NoError(t, err)
	parsed, err := x509.ParsePKIXPublicKey(publicDER)
	require.NoError(t, err)
	signature, err := base64.StdEncoding.DecodeString(details["statement_signature"])
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(details["signed_statement"]))
	ecdsaKey, ok := parsed.(*ecdsa.PublicKey)
	require.True(t, ok)
	require.True(t, ecdsa.VerifyASN1(ecdsaKey, digest[:], signature))
	require.Contains(t, details["signed_statement"], request.PublicID)
}

func TestADeviceKeyRejectsADeploy(t *testing.T) {
	f := newDeviceKeyApprovalFixture(t)
	request := f.pendingRequest(t)
	pattern := "/api/v1/deploy-approval-requests/:id/reject"
	path := "/api/v1/deploy-approval-requests/" + request.PublicID + "/reject"

	proof := f.proof(t, mfa.DeviceKeyActionRejectDeploy, request)
	w, _ := f.call(t, http.MethodPost, pattern, path, proof, f.handler.RejectDeployApprovalRequest)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}

func TestARejectStatementCantApprove(t *testing.T) {
	f := newDeviceKeyApprovalFixture(t)
	request := f.pendingRequest(t)

	w, _ := f.approve(t, request, f.proof(t, mfa.DeviceKeyActionRejectDeploy, request))
	require.Equal(t, http.StatusUnauthorized, w.Code)
	approved, err := f.database.GetDeployApprovalRequestByPublicID(request.PublicID)
	require.NoError(t, err)
	require.Equal(t, db.DeployApprovalRequestStatusPending, approved.Status)
}

func TestADeviceKeyProofForOneRequestCantApproveAnother(t *testing.T) {
	f := newDeviceKeyApprovalFixture(t)
	signed := f.pendingRequest(t)
	other := f.pendingRequest(t)

	w, _ := f.approve(t, other, f.proof(t, mfa.DeviceKeyActionApproveDeploy, signed))
	require.Equal(t, http.StatusUnauthorized, w.Code)
	pending, err := f.database.GetDeployApprovalRequestByPublicID(other.PublicID)
	require.NoError(t, err)
	require.Equal(t, db.DeployApprovalRequestStatusPending, pending.Status)
}

func TestADeviceKeyIsRefusedOnOtherRoutes(t *testing.T) {
	f := newDeviceKeyApprovalFixture(t)
	request := f.pendingRequest(t)
	proof := f.proof(t, mfa.DeviceKeyActionApproveDeploy, request)
	reached := func(c *gin.Context) { c.Status(http.StatusNoContent) }

	cases := map[string][3]string{
		// MFA on every request (extend shares approve's permission, but a device key may not sign it)
		"extend": {
			http.MethodPost, "/api/v1/deploy-approval-requests/:id/extend",
			"/api/v1/deploy-approval-requests/" + request.PublicID + "/extend",
		},
		"create an API token": {http.MethodPost, "/api/v1/api-tokens", "/api/v1/api-tokens"},
		// Step-up: a device key never opens a step-up window
		"remove a device key": {http.MethodDelete, "/api/v1/device-keys/:id", "/api/v1/device-keys/" + f.key.PublicID},
	}
	for name, tc := range cases {
		w, session := f.call(t, tc[0], tc[1], tc[2], proof, reached)
		require.Equal(t, http.StatusUnauthorized, w.Code, name)
		require.Nil(t, session.RecentStepUpAt, name)
	}
}
