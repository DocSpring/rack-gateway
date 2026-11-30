package routes_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

type phone struct {
	private *ecdsa.PrivateKey
	keyID   string
	code    string
}

func newMobileRouteEnv(t *testing.T) *mfaRouteEnv {
	t.Helper()
	return newMFARouteEnvWithOrigin(t, "phone@example.com", "https://"+mfaTestHost)
}

// mobileSession creates the phone app's session as a mobile login does (MFA not yet verified).
func (e *mfaRouteEnv) mobileSession(t *testing.T) *webSession {
	t.Helper()
	sessionToken, session, err := e.sessions.CreateSession(e.user, auth.SessionMetadata{
		Channel: db.LoginClientMobile, DeviceName: "Test iPhone",
	})
	if err != nil {
		t.Fatal(err)
	}
	return &webSession{
		token:   sessionToken,
		session: session,
		headers: map[string]string{"Authorization": "Bearer " + sessionToken},
	}
}

// enrollPhone enrolls a new P-256 key from s, as the phone app does.
func (e *mfaRouteEnv) enrollPhone(t *testing.T, s *webSession) *phone {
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
	w := e.do("POST", "/api/v1/device-keys", body, s.headers)
	assertStatus(t, w, http.StatusCreated, "enroll the phone's key")
	var resp struct {
		DeviceKey struct {
			ID string `json:"id"`
		} `json:"device_key"`
		ConfirmationCode string `json:"confirmation_code"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return &phone{private: private, keyID: resp.DeviceKey.ID, code: resp.ConfirmationCode}
}

func (e *mfaRouteEnv) confirmPhone(t *testing.T, p *phone) {
	t.Helper()
	if _, err := e.mfaService.ConfirmDeviceKey(e.user, p.keyID, p.code); err != nil {
		t.Fatal(err)
	}
}

// signSessionStatement gets the statement of s's session for p's key and signs it.
func (e *mfaRouteEnv) signSessionStatement(t *testing.T, s *webSession, p *phone) string {
	t.Helper()
	w := e.do("POST", "/api/v1/auth/mobile/mfa/challenge", fmt.Sprintf(`{"device_key_id":%q}`, p.keyID), s.headers)
	assertStatus(t, w, http.StatusOK, "start the mobile session challenge")
	var challenge struct {
		ChallengeID string `json:"challenge_id"`
		Statement   string `json:"statement"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &challenge); err != nil {
		t.Fatal(err)
	}
	statement, err := base64.StdEncoding.DecodeString(challenge.Statement)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(statement)
	signature, err := ecdsa.SignASN1(rand.Reader, p.private, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf(`{"challenge_id":%q,"signature":%q}`,
		challenge.ChallengeID, base64.StdEncoding.EncodeToString(signature))
}

func TestAMobileSessionOnlyReachesThePhoneRoutes(t *testing.T) {
	e := newMobileRouteEnv(t)
	s := e.mobileSession(t)
	p := e.enrollPhone(t, s)
	e.confirmPhone(t, p)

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
		{"DELETE", "/api/v1/device-keys/" + p.keyID, ""},
		{"POST", "/api/v1/deploy-approval-requests/dar_x/extend", "{}"},
	}
	for _, tc := range refused {
		w := e.do(tc.method, tc.path, tc.body, s.headers)
		assertStatus(t, w, http.StatusForbidden, tc.path)
	}
}

func TestAPendingMobileSessionCanOnlyEnrollAndVerify(t *testing.T) {
	e := newMobileRouteEnv(t)
	s := e.mobileSession(t)

	w := e.do("GET", "/api/v1/deploy-approval-requests", "", s.headers)
	assertStatus(t, w, http.StatusUnauthorized, "read deploy approvals before verifying")
	// A factor sent inline doesn't verify a mobile session either
	w = e.do("GET", "/api/v1/deploy-approval-requests", "", withTOTP(s.headers, e.currentCode(t)))
	assertStatus(t, w, http.StatusUnauthorized, "read deploy approvals with an inline TOTP code")
	assertStatus(t, e.do("GET", "/api/v1/device-keys", "", s.headers), http.StatusOK, "list device keys")
	e.enrollPhone(t, s)
	if e.loadSession(t, s).MFAVerifiedAt != nil {
		t.Fatal("enrolling a key verified the session")
	}
}

func TestConfirmingThePhonesKeyVerifiesItsMobileSession(t *testing.T) {
	e := newMobileRouteEnv(t)
	s := e.mobileSession(t)
	p := e.enrollPhone(t, s)

	e.confirmPhone(t, p)
	session := e.loadSession(t, s)
	if session.MFAVerifiedAt == nil {
		t.Fatal("confirming the key didn't verify the phone's session")
	}
	if session.RecentStepUpAt != nil {
		t.Fatal("confirming the key opened a step-up window on the phone's session")
	}
	assertStatus(t, e.do("GET", "/api/v1/deploy-approval-requests", "", s.headers), http.StatusOK, "read approvals")
}

func TestConfirmingAKeyEnrolledFromTheWebVerifiesNoSession(t *testing.T) {
	e := newMobileRouteEnv(t)
	web := e.newSession(t, e.user)
	e.markVerified(t, web, false)
	other := e.newSession(t, e.user)
	p := e.enrollPhone(t, web)

	e.confirmPhone(t, p)
	if e.loadSession(t, other).MFAVerifiedAt != nil {
		t.Fatal("confirming a key verified another session")
	}
}

func TestAMobileSessionVerifiesWithItsPhonesKey(t *testing.T) {
	e := newMobileRouteEnv(t)
	first := e.mobileSession(t)
	p := e.enrollPhone(t, first)
	e.confirmPhone(t, p)

	s := e.mobileSession(t)
	assertStatus(t, e.do("GET", "/api/v1/deploy-approval-requests", "", s.headers), http.StatusUnauthorized,
		"read approvals from a new sign-in")
	w := e.do("POST", "/api/v1/auth/mobile/mfa/verify", e.signSessionStatement(t, s, p), s.headers)
	assertStatus(t, w, http.StatusOK, "verify the session with the phone's key")
	session := e.loadSession(t, s)
	if session.MFAVerifiedAt == nil || session.RecentStepUpAt != nil {
		t.Fatal("the session should be verified, with no step-up window")
	}
	assertStatus(t, e.do("GET", "/api/v1/deploy-approval-requests", "", s.headers), http.StatusOK, "read approvals")
}

func TestASessionStatementOnlyVerifiesItsOwnSession(t *testing.T) {
	e := newMobileRouteEnv(t)
	first := e.mobileSession(t)
	p := e.enrollPhone(t, first)
	e.confirmPhone(t, p)
	a := e.mobileSession(t)
	b := e.mobileSession(t)

	w := e.do("POST", "/api/v1/auth/mobile/mfa/verify", e.signSessionStatement(t, a, p), b.headers)
	assertStatus(t, w, http.StatusUnauthorized, "verify session B with session A's statement")
	if e.loadSession(t, b).MFAVerifiedAt != nil || e.loadSession(t, a).MFAVerifiedAt != nil {
		t.Fatal("a statement for session A verified a session")
	}
}

func TestAWrongSignatureLeavesTheMobileSessionPending(t *testing.T) {
	e := newMobileRouteEnv(t)
	first := e.mobileSession(t)
	p := e.enrollPhone(t, first)
	e.confirmPhone(t, p)
	s := e.mobileSession(t)

	impostor := *p
	var err error
	impostor.private, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := e.do("POST", "/api/v1/auth/mobile/mfa/verify", e.signSessionStatement(t, s, &impostor), s.headers)
	assertStatus(t, w, http.StatusUnauthorized, "verify with another key's signature")
	if e.loadSession(t, s).MFAVerifiedAt != nil {
		t.Fatal("a wrong signature verified the session")
	}
}

func TestOnlyAMobileSessionVerifiesWithADeviceKey(t *testing.T) {
	e := newMobileRouteEnv(t)
	first := e.mobileSession(t)
	p := e.enrollPhone(t, first)
	e.confirmPhone(t, p)
	web := e.newSession(t, e.user)
	e.markVerified(t, web, false)

	w := e.do("POST", "/api/v1/auth/mobile/mfa/challenge", fmt.Sprintf(`{"device_key_id":%q}`, p.keyID), web.headers)
	assertStatus(t, w, http.StatusForbidden, "a web session asks for a mobile session statement")
}
