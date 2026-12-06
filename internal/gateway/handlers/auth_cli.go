package handlers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/audit"
	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/auth/mfa"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

type cliMFASubmit struct {
	state             string
	method            string
	code              string
	sessionData       string
	assertionResponse string
}

// CLILoginStart godoc
// @Summary Start CLI login
// @Description Starts a loopback CLI login and returns the identity provider URL to open in the browser.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body CLILoginStartRequest true "CLI login parameters"
// @Success 200 {object} CLILoginStartResponse
// @Failure 400 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @ID postAuthCliStart
// @Router /auth/cli/start [post]
func (h *AuthHandler) CLILoginStart(c *gin.Context) {
	var req CLILoginStartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": cliStartBindError(err)})
		return
	}
	deviceName, err := validateCLIStart(req)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	h.beginLogin(c, req, deviceName, db.LoginClientCLI)
}

// beginLogin records a validated CLI or mobile login (client) and answers with the identity provider URL. Both
// return through the same identity provider redirect (/auth/cli/callback).
func (h *AuthHandler) beginLogin(c *gin.Context, req CLILoginStartRequest, deviceName, client string) {
	if h.database == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "service_unavailable"})
		return
	}

	resp, err := h.oauth.StartLogin()
	if err != nil {
		h.auditLogin(c, client, "error")
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if err := h.database.CreateCLILoginState(db.NewCLILogin{
		State:             resp.State,
		OAuthCodeVerifier: resp.CodeVerifier,
		CLICodeChallenge:  req.CodeChallenge,
		CLIRedirectURI:    req.RedirectURI,
		CLIState:          req.State,
		Client:            client,
		InitiatorIP:       c.ClientIP(),
		InitiatorDevice:   deviceName,
	}); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to initialize login state"})
		return
	}

	// The login can't go on without its URL, so a login the audit log can't record isn't handed one.
	if !h.auditLogin(c, client, "success") {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": audit.RefusalMessage("login.start")})
		return
	}
	c.JSON(http.StatusOK, CLILoginStartResponse{AuthURL: resp.AuthURL})
}

// cliTooOldMessage answers CLIs that predate the loopback login: they start a login without sending
// any login parameters.
const cliTooOldMessage = "this rack-gateway CLI is too old for this gateway; " +
	"upgrade the rack-gateway CLI and run login again"

func cliStartBindError(err error) string {
	if errors.Is(err, io.EOF) {
		return cliTooOldMessage
	}
	return "invalid request"
}

// CLILoginCallback godoc
// @Summary Identity provider redirect for CLI login
// @Description Exchanges the authorization code and, only once that succeeds, binds the login to this browser.
// @Tags Auth
// @Param code query string false "Authorization code"
// @Param state query string true "State"
// @Param error query string false "Identity provider error"
// @Success 307 {string} string "Temporary Redirect"
// @Failure 429 {string} string "Too Many Requests (rate limited)"
// @ID getAuthCliCallback
// @Router /auth/cli/callback [get]
func (h *AuthHandler) CLILoginCallback(c *gin.Context) {
	state := strings.TrimSpace(c.Query("state"))
	if state == "" {
		cliRedirectWithError(c, "missing_state")
		return
	}
	if h.database == nil {
		cliRedirectWithError(c, "service_unavailable")
		return
	}
	record, err := h.database.GetCLILoginState(state)
	if err != nil {
		cliRedirectWithError(c, "load_failure")
		return
	}
	if record == nil || record.BrowserBindingHash.Valid || record.LoginEmail.Valid {
		// Unknown, expired, or already being completed in another browser.
		cliRedirectWithError(c, "expired")
		return
	}

	// Nothing below proves this is the browser the CLI's user is using, so failures are not recorded
	// on the login (that would let anyone holding the state end it). The browser is sent to the
	// login's own loopback address, which only reaches a CLI on the same machine as the browser.
	if providerError := strings.TrimSpace(c.Query("error")); providerError != "" {
		returnErrorToCLI(c, record, cliProviderErrorCode(providerError))
		return
	}
	code := strings.TrimSpace(c.Query("code"))
	if code == "" {
		cliRedirectWithError(c, "missing_state")
		return
	}
	login, errCode := h.cliExchangeOAuthCode(c.Request.Context(), code, record)
	if errCode == "" {
		errCode = h.cliCheckSignInAccount(c, login.Email, login.Name, login.Subject)
	}
	if errCode != "" {
		returnErrorToCLI(c, record, errCode)
		return
	}
	h.bindCLILoginBrowser(c, record, login.Email, login.Name)
}

// cliProviderErrorCode maps an identity provider error (e.g. the user declined consent) to a CLI error code.
func cliProviderErrorCode(providerError string) string {
	if providerError == "access_denied" {
		return "access_denied"
	}
	return "identity_provider_error"
}

// cliExchangeOAuthCode exchanges the identity provider code for the signed-in identity.
// Returns the identity, or an error code for the CLI.
func (h *AuthHandler) cliExchangeOAuthCode(
	ctx context.Context, code string, record *db.CLILoginState,
) (*auth.LoginResponse, string) {
	if !record.OAuthCodeVerifier.Valid {
		return nil, "session_incomplete"
	}
	loginResp, err := h.oauth.CompleteLogin(ctx, code, record.State, record.OAuthCodeVerifier.String)
	if err != nil {
		var domainErr *auth.DomainNotAllowedError
		if errors.As(err, &domainErr) {
			return nil, "unauthorized"
		}
		return nil, "exchange_failed"
	}
	loginResp.Email = strings.TrimSpace(loginResp.Email)
	return loginResp, ""
}

// bindCLILoginBrowser binds the login to this browser, which has just completed the identity provider
// login for it, and continues to MFA.
func (h *AuthHandler) bindCLILoginBrowser(c *gin.Context, record *db.CLILoginState, email, name string) {
	binding, err := newCLISecret()
	if err != nil {
		cliRedirectWithError(c, "persist_failure")
		return
	}
	bound, err := h.database.BindCLILoginBrowser(record.State, hashCLISecret(binding), email, name)
	if err != nil {
		cliRedirectWithError(c, "load_failure")
		return
	}
	if !bound {
		cliRedirectWithError(c, "expired")
		return
	}
	h.setCLILoginCookie(c, binding, cliLoginCookieMaxAge)
	c.Redirect(http.StatusTemporaryRedirect, cliMFARoute(record.State))
}

// CLILoginMFAForm godoc
// @Summary Continue CLI login in the browser
// @Description Sends the bound browser to MFA (or MFA enrollment), or back to the CLI when MFA is satisfied.
// @Tags Auth
// @Param state query string true "State"
// @Success 307 {string} string "Temporary Redirect"
// @Failure 429 {string} string "Too Many Requests (rate limited)"
// @ID getAuthCliMfa
// @Router /auth/cli/mfa [get]
func (h *AuthHandler) CLILoginMFAForm(c *gin.Context) {
	state := strings.TrimSpace(c.Query("state"))
	record, ok := h.liveBoundCLILogin(c, state)
	if !ok {
		return
	}
	if record.MFAVerifiedAt.Valid {
		c.Redirect(http.StatusTemporaryRedirect, cliReturnRoute(state))
		return
	}

	userRecord, ok := h.cliResolveUser(c, record)
	if !ok {
		return
	}

	if !db.ShouldEnforceMFA(h.mfaSettings(), userRecord) {
		if err := h.database.MarkCLILoginExempt(state); err != nil {
			h.failCLILogin(c, record, "persist_failure")
			return
		}
		c.Redirect(http.StatusTemporaryRedirect, cliReturnRoute(state))
		return
	}

	if _, err := h.createLoginSession(c, userRecord, "cli-mfa"); err != nil {
		log.Printf("cli mfa session create failed: user=%s err=%v", userRecord.Email, err)
		h.failCLILogin(c, record, "session_failed")
		return
	}

	if !userRecord.MFAEnrolled {
		h.cliRedirectToEnrollment(c, record)
		return
	}

	c.Redirect(http.StatusTemporaryRedirect, cliChallengeURL(record))
}

// cliResolveUser loads the gateway user who signed in for the bound browser. On failure the login is
// ended and the browser is sent back to the CLI with the reason.
func (h *AuthHandler) cliResolveUser(c *gin.Context, record *db.CLILoginState) (*db.User, bool) {
	email := ""
	if record.LoginEmail.Valid {
		email = strings.TrimSpace(record.LoginEmail.String)
	}
	if email == "" {
		h.failCLILogin(c, record, "session_incomplete")
		return nil, false
	}
	userRecord, err := h.database.GetUser(email)
	if err != nil {
		h.failCLILogin(c, record, "load_failure")
		return nil, false
	}
	if userRecord == nil {
		h.notifyUnauthorizedCLILogin(c, record)
		h.failCLILogin(c, record, "unauthorized")
		return nil, false
	}
	h.fillUserName(userRecord, record.LoginName.String)
	return userRecord, true
}

func (h *AuthHandler) cliRedirectToEnrollment(c *gin.Context, record *db.CLILoginState) {
	if err := h.database.MarkCLILoginEnrollmentRequired(record.State); err != nil {
		h.failCLILogin(c, record, "persist_failure")
		return
	}
	params := url.Values{}
	params.Set("enrollment", "required")
	params.Set("channel", "cli")
	params.Set("state", record.State)
	c.Redirect(http.StatusTemporaryRedirect, fmt.Sprintf("%s?%s", WebRoute("account/security"), params.Encode()))
}

// cliChallengeURL builds the MFA challenge page URL. It carries only the login state: the page asks the gateway
// where the login was started (see CLILoginInitiator), since a crafted link could put any device or address in
// its URL.
func cliChallengeURL(record *db.CLILoginState) string {
	params := url.Values{}
	params.Set("state", record.State)
	return buildChallengeURL(WebRoute("auth/mfa/challenge"), params)
}

// CLILoginMFASubmit handles both TOTP and WebAuthn verification for CLI login.
// Only the browser bound to the login may submit codes, so a third party who learns the
// login state cannot burn the user's MFA attempts.
// @Summary Verify MFA for a CLI login
// @Description Called by the browser bound to the CLI login. Answers with where to send the browser next.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body CLILoginMFARequest true "MFA proof"
// @Success 200 {object} CLILoginMFAResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 429 {object} ErrorResponse "Too many attempts"
// @Failure 503 {object} ErrorResponse
// @ID postAuthCliMfa
// @Router /auth/cli/mfa [post]
func (h *AuthHandler) CLILoginMFASubmit(c *gin.Context) {
	if h.database == nil || h.mfaService == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "service_unavailable"})
		return
	}

	parsed, ok := h.parseMFASubmitRequest(c)
	if !ok {
		return
	}

	record, errCode := h.loadBoundCLILogin(c, parsed.state)
	if errCode == "" && record.LoginError.Valid {
		errCode = strings.TrimSpace(record.LoginError.String)
	}
	if errCode != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": errCode})
		return
	}
	if record.MFAVerifiedAt.Valid {
		c.JSON(http.StatusOK, CLILoginMFAResponse{Redirect: cliReturnRoute(parsed.state)})
		return
	}
	if !record.LoginEmail.Valid {
		c.JSON(http.StatusBadRequest, gin.H{"error": "session_incomplete"})
		return
	}

	userRecord, ok := h.cliGetUserRecord(c, record.LoginEmail.String)
	if !ok {
		return
	}

	if !h.recordAuthAttempt(c, audit.ActionMFAVerify, "cli", userRecord.Email, userRecord.Name) {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": audit.RefusalMessage(audit.ActionMFAVerify)})
		return
	}
	verified := h.verifyCLILoginMFA(c, userRecord, parsed)
	status := audit.StatusSuccess
	if !verified {
		status = audit.StatusFailed
	}
	h.recordAuthResult(c, audit.ActionMFAVerify, "cli", userRecord.Email, userRecord.Name, status)
	if verified {
		c.JSON(http.StatusOK, CLILoginMFAResponse{Redirect: cliReturnRoute(parsed.state)})
	}
}

// verifyCLILoginMFA verifies the MFA proof a CLI login submitted and marks the login (and the browser session it
// came from) verified. It answers the request itself when verification fails, and reports whether it succeeded.
func (h *AuthHandler) verifyCLILoginMFA(c *gin.Context, user *db.User, parsed cliMFASubmit) bool {
	verification, err := h.performMFAVerification(
		c,
		user,
		parsed.method,
		parsed.code,
		parsed.sessionData,
		parsed.assertionResponse,
	)
	if err != nil {
		return false
	}
	if !h.markCLILoginVerified(c, parsed.state, verification) {
		return false
	}
	h.completeBrowserSessionMFA(c, user)
	return true
}

// parseMFASubmitRequest parses and validates the MFA submit request payload.
func (_ *AuthHandler) parseMFASubmitRequest(c *gin.Context) (cliMFASubmit, bool) {
	var req CLILoginMFARequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request"})
		return cliMFASubmit{}, false
	}
	method := strings.ToLower(strings.TrimSpace(req.Method))
	if method == "" {
		method = "totp"
	}
	state := strings.TrimSpace(req.State)
	if state == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "state_required"})
		return cliMFASubmit{}, false
	}
	if method == "totp" && strings.TrimSpace(req.Code) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "code_required"})
		return cliMFASubmit{}, false
	}
	return cliMFASubmit{
		state:             state,
		method:            method,
		code:              req.Code,
		sessionData:       req.SessionData,
		assertionResponse: req.AssertionResponse,
	}, true
}

// markCLILoginVerified persists MFA verification and handles errors.
func (h *AuthHandler) markCLILoginVerified(c *gin.Context, state string, verification *mfa.VerificationResult) bool {
	var methodID *int64
	if verification != nil && verification.MethodID > 0 {
		methodID = &verification.MethodID
	}
	err := h.database.MarkCLILoginVerified(state, methodID)
	if errors.Is(err, db.ErrCLILoginEnded) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "expired"})
		return false
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "persist_failure"})
		return false
	}
	return true
}

func (h *AuthHandler) performMFAVerification(
	c *gin.Context,
	user *db.User,
	method string,
	code string,
	sessionData string,
	assertionResponse string,
) (*mfa.VerificationResult, error) {
	var verification *mfa.VerificationResult
	var err error
	ipAddress := c.ClientIP()
	userAgent := c.GetHeader("User-Agent")

	switch method {
	case "totp":
		verification, err = h.mfaService.VerifyTOTP(user, strings.TrimSpace(code), ipAddress, userAgent, nil)
	case "webauthn":
		// The challenge was started by this browser's web session; it must be consumed by the same one.
		browserSession := h.cliBrowserSession(c, user)
		if browserSession == nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "browser_mismatch"})
			return nil, fmt.Errorf("browser_mismatch")
		}
		verification, err = h.mfaService.VerifyWebAuthnAssertion(
			user,
			[]byte(sessionData),
			[]byte(assertionResponse),
			ipAddress,
			userAgent,
			&browserSession.ID,
		)
	default:
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_method"})
		return nil, fmt.Errorf("invalid_method")
	}

	if err != nil {
		if h.securityNotifier != nil {
			h.securityNotifier.FailedMFAAttempt(user.Email, user.Name, ipAddress, userAgent)
		}
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_code"})
		return nil, err
	}

	return verification, nil
}
