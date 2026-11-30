package middleware

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// MobileSessionRoutes are the only routes a mobile session (the phone app's) may reach. The value says whether the
// route needs the session to have verified MFA, which a mobile session does with its phone's device key. Approving or
// rejecting a deploy also needs a device key signature of that request (MFA on every request).
var MobileSessionRoutes = map[string]bool{
	"GET /api/v1/info":                       false,
	"GET /api/v1/auth/mfa/status":            false,
	"GET /api/v1/device-keys":                false,
	"POST /api/v1/device-keys":               false,
	"POST /api/v1/auth/mobile/mfa/challenge": false,
	"POST /api/v1/auth/mobile/mfa/verify":    false,

	"GET /api/v1/deploy-approval-requests":                           true,
	"GET /api/v1/deploy-approval-requests/:id":                       true,
	"POST /api/v1/deploy-approval-requests/:id/device-key-challenge": true,
	"POST /api/v1/deploy-approval-requests/:id/approve":              true,
	"POST /api/v1/deploy-approval-requests/:id/reject":               true,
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

// allowPendingMobileSession handles a mobile session that hasn't verified MFA yet: it may reach the routes that
// don't need verification (enrolling its phone's key, verifying with it), and nothing else. It never completes MFA
// inline.
func allowPendingMobileSession(c *gin.Context, route string) bool {
	if needsVerified, ok := MobileSessionRoutes[route]; ok && !needsVerified {
		return true
	}
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error":   "mfa_required",
		"message": "Verify this phone's sign-in with its device key first.",
	})
	return false
}
