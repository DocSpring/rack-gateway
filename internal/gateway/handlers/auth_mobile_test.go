package handlers

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func validMobileStartRequest() CLILoginStartRequest {
	req := validStartRequest()
	req.RedirectURI = MobileRedirectURI
	req.State = "app-state-abcdefghijklmnop"
	req.DeviceName = "Test iPhone"
	return req
}

// mobileSignIn starts a mobile login and completes the identity provider callback. It returns where the browser
// was sent.
func (e *loopbackEnv) mobileSignIn(t *testing.T) *url.URL {
	t.Helper()
	res := e.send(t, http.MethodPost, "/api/v1/auth/mobile/start", validMobileStartRequest())
	require.Equal(t, http.StatusOK, res.StatusCode)
	res = e.send(t, http.MethodGet,
		"/api/v1/auth/cli/callback?state="+e.oauth.lastState+"&code=google-code", nil)
	require.Equal(t, http.StatusFound, res.StatusCode)
	location, err := url.Parse(res.Header.Get("Location"))
	require.NoError(t, err)
	return location
}

func (e *loopbackEnv) redeemMobileCode(t *testing.T, path, code string) (*http.Response, CLILoginResponse) {
	t.Helper()
	res := e.send(t, http.MethodPost, path, CLILoginCompleteRequest{
		LoginCode: code, CodeVerifier: loopbackTestVerifier, DeviceName: "Test iPhone", DeviceOS: "ios",
	})
	var body CLILoginResponse
	if res.StatusCode == http.StatusOK {
		require.NoError(t, json.NewDecoder(res.Body).Decode(&body))
	}
	return res, body
}

func TestAMobileLoginGivesTheAppAnUnverifiedMobileSession(t *testing.T) {
	e := newLoopbackEnv(t, true)
	location := e.mobileSignIn(t)

	// Straight back to the app: no browser binding cookie, no browser MFA step
	require.True(t, strings.HasPrefix(location.String(), MobileRedirectURI+"?"), location.String())
	require.Equal(t, "app-state-abcdefghijklmnop", location.Query().Get("state"))
	code := location.Query().Get("code")
	require.NotEmpty(t, code)

	// A mobile login's code doesn't make a CLI session, and trying doesn't use it up
	res, _ := e.redeemMobileCode(t, "/api/v1/auth/cli/complete", code)
	require.Equal(t, http.StatusBadRequest, res.StatusCode)

	res, body := e.redeemMobileCode(t, "/api/v1/auth/mobile/complete", code)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Equal(t, "mobile", body.Channel)
	require.Equal(t, "user@example.com", body.Email)
	require.False(t, body.MFAVerified)
	session, err := e.database.GetSessionByID(body.SessionID)
	require.NoError(t, err)
	require.Nil(t, session.MFAVerifiedAt)
	require.Nil(t, session.RecentStepUpAt)

	res, _ = e.redeemMobileCode(t, "/api/v1/auth/mobile/complete", code)
	require.Equal(t, http.StatusBadRequest, res.StatusCode, "a login code is redeemed once")
}

func TestAMobileLoginCodeNeedsTheAppsVerifier(t *testing.T) {
	e := newLoopbackEnv(t, true)
	code := e.mobileSignIn(t).Query().Get("code")

	res := e.send(t, http.MethodPost, "/api/v1/auth/mobile/complete", CLILoginCompleteRequest{
		LoginCode: code, CodeVerifier: strings.Repeat("x", 64),
	})
	require.Equal(t, http.StatusBadRequest, res.StatusCode)
}

func TestAMobileLoginCallbackWorksOnce(t *testing.T) {
	e := newLoopbackEnv(t, true)
	e.mobileSignIn(t)

	res := e.send(t, http.MethodGet, "/api/v1/auth/cli/callback?state="+e.oauth.lastState+"&code=google-code", nil)
	require.Equal(t, http.StatusTemporaryRedirect, res.StatusCode)
	require.Contains(t, res.Header.Get("Location"), "error=expired")
}

func TestAMobileSessionOfAUserWithoutMFAIsExempt(t *testing.T) {
	e := newLoopbackEnv(t, false)
	code := e.mobileSignIn(t).Query().Get("code")

	res, body := e.redeemMobileCode(t, "/api/v1/auth/mobile/complete", code)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.True(t, body.MFAVerified)
	session, err := e.database.GetSessionByID(body.SessionID)
	require.NoError(t, err)
	require.Nil(t, session.RecentStepUpAt, "an exempt session gets no step-up window")
}

func TestAMobileLoginGivesAStrangerNoCode(t *testing.T) {
	e := newLoopbackEnv(t, true)
	e.oauth.email = "stranger@example.com"
	location := e.mobileSignIn(t)

	require.True(t, strings.HasPrefix(location.String(), MobileRedirectURI+"?"), location.String())
	require.Equal(t, "unauthorized", location.Query().Get("error"))
	require.Empty(t, location.Query().Get("code"))
}

func TestAMobileLoginOnlyReturnsToTheApp(t *testing.T) {
	e := newLoopbackEnv(t, true)
	for _, redirect := range []string{
		loopbackTestRedirect,
		"com.docspring.rackgateway:/other",
		"com.example.evil:/auth/callback",
		"https://example.com/callback",
	} {
		req := validMobileStartRequest()
		req.RedirectURI = redirect
		res := e.send(t, http.MethodPost, "/api/v1/auth/mobile/start", req)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, redirect)
	}
}

func TestACLILoginCantReturnToTheApp(t *testing.T) {
	e := newLoopbackEnv(t, true)
	req := validStartRequest()
	req.RedirectURI = MobileRedirectURI
	res := e.send(t, http.MethodPost, "/api/v1/auth/cli/start", req)
	require.Equal(t, http.StatusBadRequest, res.StatusCode)
}
