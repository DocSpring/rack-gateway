package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/DocSpring/rack-gateway/internal/gateway/audit"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// StartTOTPEnrollment godoc
// @Summary Start TOTP enrollment
// @Description Generates a TOTP secret, provisioning URI, and backup codes for the authenticated user.
// @Tags Auth
// @Produce json
// @Success 200 {object} StartTOTPEnrollmentResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postAuthMfaEnrollTotpStart
// @Router /auth/mfa/enroll/totp/start [post]
func (h *AuthHandler) StartTOTPEnrollment(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}

	result, err := h.mfaService.StartTOTPEnrollment(ctx.userRecord)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	response := StartTOTPEnrollmentResponse{
		MethodID:    result.MethodID,
		Secret:      result.Secret,
		URI:         result.URI,
		BackupCodes: result.BackupCodes,
	}
	c.JSON(http.StatusOK, response)
}

// ConfirmTOTPEnrollment godoc
// @Summary Confirm TOTP enrollment
// @Description Confirms the TOTP secret using a verification code and optionally trusts the device.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body ConfirmTOTPEnrollmentRequest true "Enrollment confirmation payload"
// @Success 200 {object} VerifyMFAResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postAuthMfaEnrollTotpConfirm
// @Router /auth/mfa/enroll/totp/confirm [post]
func (h *AuthHandler) ConfirmTOTPEnrollment(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}

	var req ConfirmTOTPEnrollmentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if req.MethodID == 0 || strings.TrimSpace(req.Code) == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "method_id and code are required"})
		return
	}

	if err := h.mfaService.ConfirmTOTP(ctx.userRecord, req.MethodID, strings.TrimSpace(req.Code)); err != nil {
		h.notifyFailedMFAAttempt(ctx)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	h.updateMFAMethodLabel(req.MethodID, req.Label, "Authenticator App")

	trustedDeviceID, trustedCookieSet, ok := h.handleTrustedDevice(c, ctx, req.TrustDevice)
	if !ok {
		return
	}

	now, ok := h.updateSessionAfterMFA(c, ctx, trustedDeviceID, trustedCookieSet)
	if !ok {
		return
	}

	h.logMFAEnrollmentCompletion(c, ctx.userRecord, req.Label, "totp")

	response := VerifyMFAResponse{
		MFAVerifiedAt:         now,
		RecentStepUpExpiresAt: now.Add(h.stepUpWindow()),
		TrustedDeviceCookie:   trustedCookieSet,
	}
	c.JSON(http.StatusOK, response)
}

// StartYubiOTPEnrollment godoc
// @Summary Start Yubico OTP enrollment
// @Description Enrolls a Yubikey using Yubico OTP. Touch your Yubikey to generate an OTP.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body StartYubiOTPEnrollmentRequest true "Yubikey OTP"
// @Success 200 {object} StartYubiOTPEnrollmentResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postAuthMfaEnrollYubiotpStart
// @Router /auth/mfa/enroll/yubiotp/start [post]
func (h *AuthHandler) StartYubiOTPEnrollment(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}

	var req StartYubiOTPEnrollmentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		log.Printf(`{"level":"error","event":"yubiotp_bind_failed","error":%q}`, err.Error())
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("invalid request: %v", err)})
		return
	}

	result, err := h.mfaService.StartYubiOTPEnrollment(ctx.userRecord, req.YubiOTP, req.Label)
	if err != nil {
		log.Printf(
			`{"level":"error","event":"yubiotp_enrollment_failed","user":%q,"error":%q}`,
			ctx.authUser.Email,
			err.Error(),
		)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Enrolling a YubiKey verifies an OTP from it, so the session that enrolled it is MFA-verified.
	if _, ok := h.updateSessionAfterMFA(c, ctx, ctx.authUser.Session.TrustedDeviceID, false); !ok {
		return
	}

	h.logMFAEnrollmentCompletion(c, ctx.userRecord, req.Label, "yubiotp")
	c.JSON(http.StatusOK, result)
}

// StartWebAuthnEnrollment godoc
// @Summary Start WebAuthn enrollment
// @Description Begins WebAuthn credential registration. Returns a challenge for the browser.
// @Tags Auth
// @Accept json
// @Produce json
// @Success 200 {object} StartWebAuthnEnrollmentResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postAuthMfaEnrollWebauthnStart
// @Router /auth/mfa/enroll/webauthn/start [post]
func (h *AuthHandler) StartWebAuthnEnrollment(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}

	sessionID, ok := auth.GetSessionID(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session not found"})
		return
	}

	result, err := h.mfaService.StartWebAuthnEnrollment(ctx.userRecord, sessionID)
	if err != nil {
		log.Printf(
			`{"level":"error","event":"webauthn_start_failed","user":%q,"error":%q}`,
			ctx.authUser.Email,
			err.Error(),
		)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	// Debug: log what we're returning
	optionsJSON, _ := json.Marshal(result.PublicKeyOptions)
	log.Printf(
		"WebAuthn enrollment start - MethodID: %d, PublicKeyOptions JSON: %s",
		result.MethodID,
		string(optionsJSON),
	)

	response := StartWebAuthnEnrollmentResponse{
		MethodID:         result.MethodID,
		PublicKeyOptions: result.PublicKeyOptions,
		BackupCodes:      result.BackupCodes,
	}
	c.JSON(http.StatusOK, response)
}

// ConfirmWebAuthnEnrollment godoc
// @Summary Confirm WebAuthn enrollment
// @Description Completes WebAuthn credential registration with the client's credential response.
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body ConfirmWebAuthnEnrollmentRequest true "WebAuthn credential"
// @Success 200 {object} WebAuthnEnrollmentResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postAuthMfaEnrollWebauthnConfirm
// @Router /auth/mfa/enroll/webauthn/confirm [post]
func (h *AuthHandler) ConfirmWebAuthnEnrollment(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}

	var req ConfirmWebAuthnEnrollmentRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	sessionID, ok := auth.GetSessionID(c.Request.Context())
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session not found"})
		return
	}

	// Marshal credential to JSON
	credentialJSON, err := json.Marshal(req.Credential)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid credential format"})
		return
	}

	label := req.Label
	if label == "" {
		label = "Security Key"
	}

	methodID, err := h.mfaService.ConfirmWebAuthnEnrollment(
		ctx.userRecord,
		sessionID,
		req.MethodID,
		credentialJSON,
		label,
	)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	_, ok = h.updateSessionAfterMFA(c, ctx, ctx.authUser.Session.TrustedDeviceID, false)
	if !ok {
		return
	}

	h.logMFAEnrollmentCompletion(c, ctx.userRecord, label, "webauthn")

	c.JSON(http.StatusOK, gin.H{"status": "enrolled", "method_id": methodID})
}

func (h *AuthHandler) notifyFailedMFAAttempt(ctx *mfaContext) {
	if h.securityNotifier != nil {
		h.securityNotifier.FailedMFAAttempt(ctx.userRecord.Email, ctx.userRecord.Name, ctx.ipAddress, ctx.userAgent)
	}
}

func (h *AuthHandler) updateMFAMethodLabel(methodID int64, label, defaultLabel string) {
	if h.database == nil {
		return
	}
	trimmed := strings.TrimSpace(label)
	if trimmed == "" {
		trimmed = defaultLabel
	}
	if err := h.database.UpdateMFAMethodLabel(methodID, trimmed); err != nil {
		log.Printf("failed updating MFA method label: %v", err)
	}
}

func (h *AuthHandler) logMFAEnrollmentCompletion(c *gin.Context, user *db.User, label, methodType string) {
	methodLabel := strings.TrimSpace(label)
	if methodLabel == "" {
		methodLabel = defaultMFAMethodLabel(methodType)
	}
	h.auditMFAEvent(c, user, mfaAuditEvent{
		scope:        audit.ActionScopeMFAMethod,
		verb:         audit.ActionVerbEnroll,
		resourceType: "mfa_method",
		resource:     methodType,
		details:      map[string]interface{}{"label": methodLabel},
	})
}

func defaultMFAMethodLabel(methodType string) string {
	switch methodType {
	case "totp":
		return "Authenticator App"
	case "yubiotp":
		return "Yubikey"
	default:
		return "Security Key"
	}
}
