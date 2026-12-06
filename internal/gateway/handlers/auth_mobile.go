package handlers

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// The phone app signs in like the CLI (RFC 8252), with its custom URL scheme in place of a loopback listener:
//
//  1. The app calls /auth/mobile/start with an S256 code challenge, its own state and MobileRedirectURI, and opens
//     the identity provider URL it gets back in the system browser (ASWebAuthenticationSession, a Custom Tab).
//  2. The identity provider returns to /auth/cli/callback, the redirect deployments have already registered. From there
//     the login continues as a CLI login does, in the same browser sheet: the person verifies one of their MFA
//     factors (a TOTP code, a passkey, a security key), and /auth/cli/return redirects to MobileRedirectURI with a
//     single-use login code and the app's state.
//  3. The app redeems the code with its code verifier at /auth/mobile/complete, for a mobile session that has just
//     stepped up. That session can only reach the phone's routes (see middleware.MobileSessionRoutes); it enrolls the
//     phone's device key inside the step-up window, and the key signs each approval.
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
// @ID postAuthMobileStart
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
// @ID postAuthMobileComplete
// @Router /auth/mobile/complete [post]
func (h *AuthHandler) MobileLoginComplete(c *gin.Context) {
	h.redeemLoginCode(c, db.LoginClientMobile)
}

func (h *AuthHandler) notifyMobileLoginComplete(c *gin.Context, user *db.User) {
	if h.securityNotifier == nil {
		return
	}
	h.securityNotifier.LoginAttempt(
		user.Email, user.Name, db.LoginClientMobile, "complete", c.ClientIP(), c.GetHeader("User-Agent"), true,
	)
}
