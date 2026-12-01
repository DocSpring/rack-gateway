package routes_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

func newMobileRouteEnv(t *testing.T) *mfaRouteEnv {
	t.Helper()
	return newMFARouteEnvWithOrigin(t, "phone@example.com", "https://"+mfaTestHost)
}

// mobileSession creates the phone app's session as redeeming a mobile login's code does: MFA verified in the browser,
// and with stepUp, inside the step-up window (the phone has just signed in).
func (e *mfaRouteEnv) mobileSession(t *testing.T, stepUp bool) *webSession {
	t.Helper()
	sessionToken, session, err := e.sessions.CreateSession(e.user, auth.SessionMetadata{
		Channel: db.LoginClientMobile, DeviceName: "Test iPhone",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := &webSession{
		token:   sessionToken,
		session: session,
		headers: map[string]string{"Authorization": "Bearer " + sessionToken},
	}
	e.markVerified(t, s, stepUp)
	return s
}

// enrollPhone posts a new P-256 key from s, as the phone app does.
func (e *mfaRouteEnv) enrollPhone(t *testing.T, s *webSession) *httptest.ResponseRecorder {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&private.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"label":"Test iPhone","platform":"ios","public_key":%q}`,
		base64.StdEncoding.EncodeToString(der))
	return e.do("POST", "/api/v1/device-keys", body, s.headers)
}

func TestAMobileSessionOnlyReachesThePhoneRoutes(t *testing.T) {
	e := newMobileRouteEnv(t)
	s := e.mobileSession(t, true)
	w := e.enrollPhone(t, s)
	assertStatus(t, w, http.StatusCreated, "enroll the phone's key")
	var key struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &key); err != nil {
		t.Fatal(err)
	}

	allowed := []struct{ method, path string }{
		{"GET", "/api/v1/info"},
		{"GET", "/api/v1/device-keys"},
		{"GET", "/api/v1/deploy-approval-requests"},
	}
	for _, tc := range allowed {
		assertStatus(t, e.do(tc.method, tc.path, "", s.headers), http.StatusOK, tc.path)
	}
	refused := []struct{ method, path, body string }{
		{"GET", "/api/v1/users", ""},
		{"GET", "/api/v1/api-tokens", ""},
		{"POST", "/api/v1/api-tokens", `{"name":"x","permissions":["convox:app:list"]}`},
		{"POST", "/api/v1/auth/mfa/enroll/totp/start", "{}"},
		{"GET", "/api/v1/rack-proxy/apps", ""},
		{"DELETE", "/api/v1/device-keys/" + key.ID, ""},
		{"POST", "/api/v1/deploy-approval-requests/dar_x/extend", "{}"},
	}
	for _, tc := range refused {
		w := e.do(tc.method, tc.path, tc.body, s.headers)
		assertStatus(t, w, http.StatusForbidden, tc.path)
	}
}

// The phone enrolls its key right after signing in, inside the step-up window its browser MFA opened. Later, the
// session can still read and decide approvals, but a new key needs a new sign-in.
func TestEnrollingAPhonesKeyNeedsARecentStepUp(t *testing.T) {
	e := newMobileRouteEnv(t)
	s := e.mobileSession(t, false)

	assertStatus(t, e.enrollPhone(t, s), http.StatusUnauthorized, "enroll outside the step-up window")
	assertStatus(t, e.do("GET", "/api/v1/deploy-approval-requests", "", s.headers), http.StatusOK, "read approvals")

	assertStatus(t, e.enrollPhone(t, e.mobileSession(t, true)), http.StatusCreated, "enroll right after signing in")
}
