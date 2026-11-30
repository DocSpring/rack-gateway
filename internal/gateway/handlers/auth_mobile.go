package handlers

import (
	"errors"
	"log"
	"net/http"
	"net/url"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// The phone app signs in like the CLI (RFC 8252), with its custom URL scheme in place of a loopback listener:
//
//  1. The app calls /auth/mobile/start with an S256 code challenge, its own state and MobileRedirectURI, and opens
//     the identity provider URL it gets back in the system browser (ASWebAuthenticationSession, a Custom Tab).
//  2. The identity provider returns to /auth/cli/callback, the redirect deployments have already registered. A mobile
//     login has no browser MFA step: the callback records who signed in and redirects to MobileRedirectURI with a
//     single-use login code and the app's state.
//  3. The app redeems the code with its code verifier at /auth/mobile/complete, for a mobile session. That session
//     can only reach the phone's routes (see middleware.MobileSessionRoutes), and verifies MFA with the phone's
//     device key: by confirming the key on the computer the first time, then by signing a statement.
//
// Another app that registers the same scheme can receive the code, but can't redeem it without the verifier.

// MobileRedirectURI is the only redirect URI a mobile login accepts: the phone app's custom scheme.
const MobileRedirectURI = "com.docspring.rackgateway:/auth/callback"

var errInvalidMobileRedirectURI = errors.New("redirect_uri must be " + MobileRedirectURI)

// MobileLoginStart godoc
// @Summary Start mobile login
// @Description Starts a phone app login and returns the identity provider URL to open in the system browser.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body CLILoginStartRequest true "Mobile login parameters (redirect_uri is the app's callback)"
// @Success 200 {object} CLILoginStartResponse
// @Failure 400 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/mobile/start [post]
func (h *AuthHandler) MobileLoginStart(c *gin.Context) {
	var req CLILoginStartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if err := validatePKCEStart(req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if req.RedirectURI != MobileRedirectURI {
		c.JSON(http.StatusBadRequest, gin.H{"error": errInvalidMobileRedirectURI.Error()})
		return
	}
	h.beginLogin(c, req, sanitizeDeviceName(req.DeviceName), db.LoginClientMobile)
}

// MobileLoginComplete godoc
// @Summary Finalize mobile login
// @Description Redeems the single-use login code delivered to the phone app, proving possession of the PKCE code
// @Description verifier, and returns a mobile session token. The session verifies MFA with the phone's device key.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body CLILoginCompleteRequest true "Mobile login payload"
// @Success 200 {object} CLILoginResponse
// @Failure 400 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Router /auth/mobile/complete [post]
func (h *AuthHandler) MobileLoginComplete(c *gin.Context) {
	h.redeemLoginCode(c, db.LoginClientMobile)
}

// returnLoginCodeToApp records who signed in to a mobile login and sends the browser to the app with its login code.
// Only a gateway user gets a code.
func (h *AuthHandler) returnLoginCodeToApp(c *gin.Context, record *db.CLILoginState, login *auth.LoginResponse) {
	user, err := h.database.GetUser(login.Email)
	if err != nil {
		returnErrorToCLI(c, record, "load_failure")
		return
	}
	if user == nil {
		record.LoginEmail.String, record.LoginName.String = login.Email, login.Name
		h.notifyUnauthorizedCLILogin(c, record)
		h.endCLILogin(record, "unauthorized", c)
		returnErrorToCLI(c, record, "unauthorized")
		return
	}
	loginCode, err := newCLISecret()
	if err != nil {
		returnErrorToCLI(c, record, "persist_failure")
		return
	}
	stored, err := h.database.CompleteMobileLogin(record.State, login.Email, login.Name, hashCLISecret(loginCode))
	if err != nil {
		returnErrorToCLI(c, record, "persist_failure")
		return
	}
	if !stored {
		returnErrorToCLI(c, record, "expired")
		return
	}
	redirectToCLI(c, record, url.Values{"code": {loginCode}})
}

// exemptMobileSession lets a mobile session of a user with no MFA enforced skip the MFA challenge, as a CLI login
// does. Everyone else's mobile session verifies MFA with a device key.
func (h *AuthHandler) exemptMobileSession(session *db.UserSession, user *db.User) {
	if db.ShouldEnforceMFA(h.mfaSettings(), user) {
		return
	}
	now := session.CreatedAt
	if err := h.sessions.ExemptSessionFromMFAChallenge(session.ID, now, nil); err != nil {
		log.Printf("failed to exempt mobile session from MFA: %v", err)
		return
	}
	session.MFAVerifiedAt = &now
}

func (h *AuthHandler) notifyMobileLoginComplete(c *gin.Context, user *db.User) {
	if h.securityNotifier == nil {
		return
	}
	h.securityNotifier.LoginAttempt(
		user.Email, user.Name, db.LoginClientMobile, "complete", c.ClientIP(), c.GetHeader("User-Agent"), true,
	)
}
