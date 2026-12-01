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

// mobileSignIn starts a mobile login and completes the identity provider callback in the app's browser sheet. It
// returns the gateway state and the sheet's binding cookie.
func (e *loopbackEnv) mobileSignIn(t *testing.T) (string, *http.Cookie) {
	t.Helper()
	res := e.send(t, http.MethodPost, "/api/v1/auth/mobile/start", validMobileStartRequest())
	require.Equal(t, http.StatusOK, res.StatusCode)
	state := e.oauth.lastState
	res = e.send(t, http.MethodGet, "/api/v1/auth/cli/callback?state="+state+"&code=google-code", nil)
	require.Equal(t, http.StatusTemporaryRedirect, res.StatusCode)
	require.Equal(t, cliMFARoute(state), res.Header.Get("Location"), "the sheet goes on to MFA, not to the app")
	binding := findCookie(res, cliLoginCookie)
	require.NotNil(t, binding)
	return state, binding
}

// appRedirect follows the sheet back to the app once MFA is done (or exempt), and returns where it was sent.
func (e *loopbackEnv) appRedirect(t *testing.T, state string, binding *http.Cookie) *url.URL {
	t.Helper()
	res := e.send(t, http.MethodGet, cliReturnRoute(state), nil, binding)
	require.Equal(t, http.StatusFound, res.StatusCode)
	location, err := url.Parse(res.Header.Get("Location"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(location.String(), MobileRedirectURI+"?"), location.String())
	require.Equal(t, "app-state-abcdefghijklmnop", location.Query().Get("state"))
	return location
}

// mobileCode signs in from the app with MFA verified in the sheet, and returns the login code the app receives.
func (e *loopbackEnv) mobileCode(t *testing.T) string {
	t.Helper()
	state, binding := e.mobileSignIn(t)
	require.NoError(t, e.database.MarkCLILoginVerified(state, nil))
	code := e.appRedirect(t, state, binding).Query().Get("code")
	require.NotEmpty(t, code)
	return code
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

func TestAMobileLoginVerifiesMFAInTheSheetBeforeReturningToTheApp(t *testing.T) {
	e := newLoopbackEnv(t, true)
	state, binding := e.mobileSignIn(t)

	// No code before MFA: the sheet is sent back to the MFA step
	res := e.send(t, http.MethodGet, cliReturnRoute(state), nil, binding)
	require.Equal(t, http.StatusFound, res.StatusCode)
	require.Equal(t, cliMFARoute(state), res.Header.Get("Location"))

	require.NoError(t, e.database.MarkCLILoginVerified(state, nil))
	code := e.appRedirect(t, state, binding).Query().Get("code")
	require.NotEmpty(t, code)

	// A mobile login's code doesn't make a CLI session, and trying doesn't use it up
	res, _ = e.redeemMobileCode(t, "/api/v1/auth/cli/complete", code)
	require.Equal(t, http.StatusBadRequest, res.StatusCode)

	res, body := e.redeemMobileCode(t, "/api/v1/auth/mobile/complete", code)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Equal(t, "mobile", body.Channel)
	require.Equal(t, "user@example.com", body.Email)
	require.True(t, body.MFAVerified)
	session, err := e.database.GetSessionByID(body.SessionID)
	require.NoError(t, err)
	require.NotNil(t, session.MFAVerifiedAt)
	require.NotNil(t, session.RecentStepUpAt, "the phone enrolls its key inside this step-up window")

	res, _ = e.redeemMobileCode(t, "/api/v1/auth/mobile/complete", code)
	require.Equal(t, http.StatusBadRequest, res.StatusCode, "a login code is redeemed once")
}

func TestAMobileLoginCodeNeedsTheAppsVerifier(t *testing.T) {
	e := newLoopbackEnv(t, true)
	code := e.mobileCode(t)

	res := e.send(t, http.MethodPost, "/api/v1/auth/mobile/complete", CLILoginCompleteRequest{
		LoginCode: code, CodeVerifier: strings.Repeat("x", 64),
	})
	require.Equal(t, http.StatusBadRequest, res.StatusCode)
}

func TestAMobileLoginCallbackWorksOnce(t *testing.T) {
	e := newLoopbackEnv(t, true)
	state, _ := e.mobileSignIn(t)

	res := e.send(t, http.MethodGet, "/api/v1/auth/cli/callback?state="+state+"&code=google-code", nil)
	require.Equal(t, http.StatusTemporaryRedirect, res.StatusCode)
	require.Contains(t, res.Header.Get("Location"), "error=expired")
}

func TestAMobileSessionOfAUserWithoutMFAIsExempt(t *testing.T) {
	e := newLoopbackEnv(t, false)
	state, binding := e.mobileSignIn(t)
	res := e.send(t, http.MethodGet, cliMFARoute(state), nil, binding)
	require.Equal(t, http.StatusTemporaryRedirect, res.StatusCode)
	require.Equal(t, cliReturnRoute(state), res.Header.Get("Location"))
	code := e.appRedirect(t, state, binding).Query().Get("code")

	res, body := e.redeemMobileCode(t, "/api/v1/auth/mobile/complete", code)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.True(t, body.MFAVerified)
	session, err := e.database.GetSessionByID(body.SessionID)
	require.NoError(t, err)
	require.Nil(t, session.RecentStepUpAt, "an exempt session gets no step-up window, so it can't enroll a key")
}

func TestAMobileLoginGivesAStrangerNoCode(t *testing.T) {
	e := newLoopbackEnv(t, true)
	e.oauth.email = "stranger@example.com"
	state, binding := e.mobileSignIn(t)

	res := e.send(t, http.MethodGet, cliMFARoute(state), nil, binding)
	require.Equal(t, http.StatusFound, res.StatusCode)
	location, err := url.Parse(res.Header.Get("Location"))
	require.NoError(t, err)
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
