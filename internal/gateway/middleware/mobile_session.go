package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// MobileSessionRoutes are the only routes a mobile session (the phone app's) may reach. The phone's sign-in verified
// MFA in the browser, and enrolling its device key needs that step-up to be recent. Approving or rejecting a deploy
// also needs a device key signature of that request (MFA on every request).
var MobileSessionRoutes = map[string]struct{}{
	"GET /api/v1/info":            {},
	"GET /api/v1/auth/mfa/status": {},
	"GET /api/v1/device-keys":     {},
	"POST /api/v1/device-keys":    {},

	"GET /api/v1/deploy-approval-requests":                           {},
	"GET /api/v1/deploy-approval-requests/:id":                       {},
	"POST /api/v1/deploy-approval-requests/:id/device-key-challenge": {},
	"POST /api/v1/deploy-approval-requests/:id/approve":              {},
	"POST /api/v1/deploy-approval-requests/:id/reject":               {},
}

func isMobileSession(authUser *auth.User) bool {
	return authUser != nil && authUser.Session != nil && authUser.Session.Channel == db.LoginClientMobile
}

// allowMobileSessionRoute refuses a mobile session's request for any route outside MobileSessionRoutes.
func allowMobileSessionRoute(c *gin.Context, authUser *auth.User) bool {
	if !isMobileSession(authUser) {
		return true
	}
	if _, ok := MobileSessionRoutes[c.Request.Method+" "+c.FullPath()]; ok {
		return true
	}
	refuseMobileSession(c)
	return false
}

func refuseMobileSession(c *gin.Context) {
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error":   "mobile_session_route",
		"message": "The phone app's session can only approve and reject deploys.",
	})
}
