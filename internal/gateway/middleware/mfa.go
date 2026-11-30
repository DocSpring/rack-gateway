package middleware

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	gtwlog "github.com/DocSpring/rack-gateway/internal/gateway/logging"
	"github.com/DocSpring/rack-gateway/internal/gateway/rbac"
)

// EnforceMFARequirements applies MFA policy based on the canonical HTTP route permissions map.
// It must run after authentication so the authenticated user is available on the context.
func EnforceMFARequirements(
	mfaService MFAVerifier,
	database *db.Database,
	settings db.MFASettingsSource,
) gin.HandlerFunc {
	return func(c *gin.Context) {
		pattern := c.FullPath()
		if pattern == "" {
			c.Next()
			return
		}

		permissions, ok := getMFAPermissions(c, pattern)
		if !ok {
			return
		}

		level := rbac.GetMFALevel(permissions)
		enforceMFALevel(c, level, mfaService, database, settings)
	}
}

func getMFAPermissions(c *gin.Context, pattern string) ([]string, bool) {
	method := c.Request.Method
	permissions, ok := rbac.HTTPMFAPermissions(method, pattern)
	if !ok {
		gtwlog.Errorf("mfa: missing MFA permission mapping for method=%s path=%s", method, pattern)
		c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
			"error":   "mfa_configuration_error",
			"message": "MFA policy misconfiguration detected. Please contact an administrator.",
		})
	}
	return permissions, ok
}

func enforceMFALevel(
	c *gin.Context,
	level rbac.MFALevel,
	mfaService MFAVerifier,
	database *db.Database,
	settings db.MFASettingsSource,
) {
	switch level {
	case rbac.MFANone:
		c.Next()
	case rbac.MFAStepUpOnceEnrolled:
		enforceStepUpOnceEnrolled(c, mfaService, database, settings)
	case rbac.MFAStepUp:
		enforceStepUpMFA(c, mfaService, database, settings)
	case rbac.MFAAlways:
		enforceAlwaysMFA(c, mfaService, database)
	default:
		handleUnknownMFALevel(c, level)
	}
}

func enforceStepUpMFA(c *gin.Context, mfaService MFAVerifier, database *db.Database, settings db.MFASettingsSource) {
	if checkStepUpMFA(c, mfaService, database, settings) {
		c.Next()
	}
}

// enforceStepUpOnceEnrolled requires step-up from a user who has a factor. A user enrolling their first factor has
// nothing to verify with. A user record that can't be loaded gets step-up.
func enforceStepUpOnceEnrolled(
	c *gin.Context,
	mfaService MFAVerifier,
	database *db.Database,
	settings db.MFASettingsSource,
) {
	if authUser, ok := auth.GetAuthUser(c.Request.Context()); ok && authUser != nil && !authUser.IsAPIToken {
		if user := getUserRecord(c, database, authUser.Email); user != nil && !user.MFAEnrolled {
			c.Next()
			return
		}
	}
	enforceStepUpMFA(c, mfaService, database, settings)
}

func enforceAlwaysMFA(c *gin.Context, mfaService MFAVerifier, database *db.Database) {
	authUser, ok := auth.GetAuthUser(c.Request.Context())
	if !ok || authUser == nil {
		denyMFA(c)
		return
	}
	// API tokens don't have MFA. A request whose inline MFA was verified by an earlier check
	// (completing the session's pending MFA challenge) has already proven a factor.
	if authUser.IsAPIToken || inlineMFAVerified(c) {
		c.Next()
		return
	}
	var verified bool
	if authUser.MFAType == mfaTypeDeviceKey {
		verified = verifyDeviceKeyProof(c, mfaService, database, authUser)
	} else {
		verified = verifyInlineMFA(c, mfaService, database, authUser)
	}
	if !verified {
		if !c.IsAborted() {
			denyMFA(c)
		}
		return
	}
	c.Next()
}

func handleUnknownMFALevel(c *gin.Context, level rbac.MFALevel) {
	method := c.Request.Method
	pattern := c.FullPath()
	gtwlog.Errorf("mfa: unknown MFA level=%d for method=%s path=%s", level, method, pattern)
	c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{
		"error":   "mfa_configuration_error",
		"message": "MFA policy misconfiguration detected. Please contact an administrator.",
	})
}

// checkStepUpMFA verifies the user has recently completed step-up MFA.
func checkStepUpMFA(c *gin.Context, mfaService MFAVerifier, database *db.Database, source db.MFASettingsSource) bool {
	authUser, ok := auth.GetAuthUser(c.Request.Context())
	if !ok || authUser == nil {
		gtwlog.DebugTopicf(
			gtwlog.TopicMFAStepUp,
			"no auth user on context, method=%s path=%s",
			c.Request.Method,
			c.FullPath(),
		)
		denyStepUp(c)
		return false
	}

	gtwlog.DebugTopicf(
		gtwlog.TopicMFAStepUp,
		"evaluating user=%s method=%s path=%s",
		authUser.Email,
		c.Request.Method,
		c.FullPath(),
	)

	// API tokens bypass step-up MFA
	if authUser.IsAPIToken {
		gtwlog.DebugTopicf(gtwlog.TopicMFAStepUp, "user=%s is API token, bypassing", authUser.Email)
		return true
	}

	if !checkSessionMFAVerified(c, database, authUser) {
		return false
	}

	settings, ok := currentMFASettings(c, source)
	if !ok {
		return false
	}
	if checkRecentStepUp(authUser, settings) {
		return true
	}

	return attemptInlineMFAVerification(c, mfaService, database, authUser)
}

func checkSessionMFAVerified(c *gin.Context, database *db.Database, authUser *auth.User) bool {
	session := authUser.Session
	if session == nil || session.MFAVerifiedAt == nil {
		gtwlog.DebugTopicf(gtwlog.TopicMFAStepUp, "user=%s missing session or mfa verified timestamp", authUser.Email)
		handleMissingMFAVerification(c, database, authUser)
		return false
	}
	return true
}

func handleMissingMFAVerification(c *gin.Context, database *db.Database, authUser *auth.User) {
	user := getUserRecord(c, database, authUser.Email)
	if user != nil && user.MFAEnrolled {
		gtwlog.DebugTopicf(
			gtwlog.TopicMFAStepUp,
			"user=%s is enrolled but not verified, sending step-up required",
			authUser.Email,
		)
		denyStepUp(c)
		return
	}
	gtwlog.DebugTopicf(
		gtwlog.TopicMFAStepUp,
		"user=%s not enrolled, sending enrollment required",
		authUser.Email,
	)
	denyMFAEnrollment(c)
}

func getUserRecord(c *gin.Context, database *db.Database, email string) *db.User {
	user := auth.GetAuthUserRecord(c.Request.Context())
	if user == nil && database != nil {
		loadedUser, err := database.GetUser(email)
		if err == nil && loadedUser != nil {
			return loadedUser
		}
	}
	return user
}

func checkRecentStepUp(authUser *auth.User, settings *db.MFASettings) bool {
	session := authUser.Session
	window := settings.StepUpWindow()
	if recent := session.RecentStepUpAt; recent != nil && time.Since(*recent) <= window {
		gtwlog.DebugTopicf(
			gtwlog.TopicMFAStepUp,
			"user=%s has recent step up at %s (window %s)",
			authUser.Email,
			recent.UTC().Format(time.RFC3339Nano),
			window,
		)
		return true
	}
	return false
}

func attemptInlineMFAVerification(
	c *gin.Context,
	mfaService MFAVerifier,
	database *db.Database,
	authUser *auth.User,
) bool {
	gtwlog.DebugTopicf(
		gtwlog.TopicMFAStepUp,
		"user=%s no recent step up, attempting inline verification",
		authUser.Email,
	)
	if verifyInlineMFA(c, mfaService, database, authUser) {
		gtwlog.DebugTopicf(gtwlog.TopicMFAStepUp, "user=%s inline verification succeeded", authUser.Email)
		return true
	}

	if c.IsAborted() {
		gtwlog.DebugTopicf(gtwlog.TopicMFAStepUp, "user=%s request aborted inside inline verification", authUser.Email)
		return false
	}

	gtwlog.DebugTopicf(gtwlog.TopicMFAStepUp, "user=%s inline verification missing or failed, denying", authUser.Email)
	denyStepUp(c)
	return false
}

// verifyInlineMFA verifies the MFA proof the request carries. On success the request's session has stepped up, and
// AuditBeforeActing saves that once the request's audit attempt is written. This is used for both MFAAlways and
// MFAStepUp routes when MFA is provided inline.
func verifyInlineMFA(c *gin.Context, mfaService MFAVerifier, database *db.Database, authUser *auth.User) bool {
	if !preconditionsMet(authUser, mfaService, database) {
		return false
	}

	user := loadUserOrAbort(c, database, authUser.Email)
	if user == nil {
		return false
	}

	if !verifyByType(c, mfaService, database, user, authUser) {
		return false
	}
	applyInlineMFA(c, authUser.Session, false)
	return true
}

func preconditionsMet(authUser *auth.User, mfaService MFAVerifier, database *db.Database) bool {
	if mfaService == nil || database == nil || authUser == nil {
		return false
	}
	session := authUser.Session
	if session == nil || session.MFAVerifiedAt == nil {
		return false
	}
	if authUser.MFAType == "" || authUser.MFAValue == "" {
		return false
	}
	return true
}

func loadUserOrAbort(c *gin.Context, database *db.Database, email string) *db.User {
	user, err := database.GetUser(email)
	if err != nil || user == nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error":   "user_not_found",
			"message": "User not found",
		})
		return nil
	}
	return user
}

func verifyByType(
	c *gin.Context,
	mfaService MFAVerifier,
	database *db.Database,
	user *db.User,
	authUser *auth.User,
) bool {
	sessionID := &authUser.Session.ID
	switch authUser.MFAType {
	case "totp":
		result, err := mfaService.VerifyTOTP(
			user,
			authUser.MFAValue,
			c.ClientIP(),
			c.GetHeader("User-Agent"),
			sessionID,
		)
		if err != nil {
			return handleVerifyError(c, authUser.MFAType, err)
		}
		if result != nil {
			log.Printf("Inline MFA verification successful: method_id=%d", result.MethodID)
		}
		return true
	case "webauthn":
		if err := verifyInlineWebAuthn(
			mfaService,
			database,
			user,
			authUser.MFAValue,
			c.ClientIP(),
			c.GetHeader("User-Agent"),
			sessionID,
		); err != nil {
			return handleVerifyError(c, authUser.MFAType, err)
		}
		return true
	case mfaTypeDeviceKey:
		// Only a route that needs MFA on every request takes a device key (enforceAlwaysMFA)
		refuseDeviceKey(c)
		return false
	default:
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{
			"error":   "invalid_mfa_type",
			"message": "MFA type must be 'totp' or 'webauthn'",
		})
		return false
	}
}

func handleVerifyError(c *gin.Context, mfaType string, err error) bool {
	if errors.Is(err, db.ErrMFAAttemptLimit) {
		c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{
			"error":   "mfa_rate_limited",
			"message": "Too many failed MFA attempts. Wait 5 minutes and try again.",
		})
		return false
	}
	message := "Verification code is incorrect or has expired. Please try again."
	switch mfaType {
	case "webauthn":
		message = "Security key verification failed. Please try again."
	case mfaTypeDeviceKey:
		message = "Device key verification failed. Please try again."
	}
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error":   "mfa_verification_failed",
		"message": message,
	})
	return false
}

// denyStepUp sends a step-up MFA required response.
func denyStepUp(c *gin.Context) {
	c.Header("X-MFA-Required", "step-up")
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error":   "mfa_step_up_required",
		"message": "Multi-factor authentication is required for this action.",
	})
}

func denyMFAEnrollment(c *gin.Context) {
	c.Header("X-MFA-Required", "enrollment")
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error":   "mfa_enrollment_required",
		"message": "Multi-factor authentication must be enabled for this account before continuing.",
	})
}

// denyMFA sends an inline MFA required response.
func denyMFA(c *gin.Context) {
	c.Header("X-MFA-Required", "always")
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error":   "mfa_required",
		"message": "Multi-factor authentication is required for this sensitive operation.",
	})
}

// verifyInlineWebAuthn decodes and verifies inline WebAuthn assertion data
func verifyInlineWebAuthn(
	mfaService MFAVerifier,
	_ *db.Database,
	user *db.User,
	encodedData, ipAddress, userAgent string,
	sessionID *int64,
) error {
	// Decode base64
	jsonData, err := base64.StdEncoding.DecodeString(encodedData)
	if err != nil {
		return err
	}

	// Parse JSON structure to extract session_data and assertion_response
	var inlineData struct {
		SessionData       string `json:"session_data"`
		AssertionResponse string `json:"assertion_response"`
	}

	if err := json.Unmarshal(jsonData, &inlineData); err != nil {
		return err
	}

	// Verify the WebAuthn assertion using the MFA service
	_, err = mfaService.VerifyWebAuthnAssertion(
		user,
		[]byte(inlineData.SessionData),
		[]byte(inlineData.AssertionResponse),
		ipAddress,
		userAgent,
		sessionID,
	)

	return err
}
