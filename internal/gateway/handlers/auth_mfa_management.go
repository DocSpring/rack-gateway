package handlers

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/audit"
	"github.com/DocSpring/rack-gateway/internal/gateway/auth"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	gtwlog "github.com/DocSpring/rack-gateway/internal/gateway/logging"
	"github.com/DocSpring/rack-gateway/internal/gateway/rbac"
)

// RegenerateBackupCodes godoc
// @Summary Regenerate backup codes
// @Description Generates a new set of MFA backup codes. All prior codes become invalid.
// @Tags Auth
// @Produce json
// @Success 200 {object} BackupCodesResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postAuthMfaBackupCodesRegenerate
// @Router /auth/mfa/backup-codes/regenerate [post]
func (h *AuthHandler) RegenerateBackupCodes(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}

	codes, err := h.mfaService.GenerateBackupCodes(ctx.userRecord.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	h.auditMFAEvent(c, ctx.userRecord, mfaAuditEvent{
		scope:        audit.ActionScopeMFABackupCodes,
		verb:         rbac.ActionGenerate.String(),
		resourceType: "mfa_backup_codes",
		resource:     strconv.FormatInt(ctx.userRecord.ID, 10),
		details:      map[string]interface{}{"count": len(codes)},
	})
	c.JSON(http.StatusOK, BackupCodesResponse{BackupCodes: codes})
}

// GetMFAStatus godoc
// @Summary Get MFA status for current session
// @Description Returns enrollment state, configured methods, trusted devices, and backup code summary.
// @Tags Auth
// @Produce json
// @Success 200 {object} MFAStatusResponse
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Security BearerToken
// @ID getAuthMfaStatus
// @Router /auth/mfa/status [get]
func (h *AuthHandler) GetMFAStatus(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}

	methods, err := h.database.ListMFAMethods(ctx.userRecord.ID)
	if err != nil {
		gtwlog.Errorf("Failed to list MFA methods for user %d (%s): %v",
			ctx.userRecord.ID, ctx.userRecord.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list mfa methods"})
		return
	}
	trustedDevices, err := h.database.ListTrustedDevices(ctx.userRecord.ID)
	if err != nil {
		gtwlog.Errorf("Failed to list trusted devices for user %d (%s): %v",
			ctx.userRecord.ID, ctx.userRecord.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list trusted devices"})
		return
	}
	backupCodes, err := h.database.ListBackupCodes(ctx.userRecord.ID)
	if err != nil {
		gtwlog.Errorf("Failed to list backup codes for user %d (%s): %v",
			ctx.userRecord.ID, ctx.userRecord.Email, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list backup codes"})
		return
	}

	isCLIRequest := c.GetHeader("Authorization") != ""
	methodResp := filterMFAMethods(methods, isCLIRequest)
	trustedResp := filterTrustedDevices(trustedDevices)
	summary := summarizeBackupCodes(backupCodes)
	current := h.mfaSettings()
	recentExpires := calculateStepUpExpiration(ctx.authUser.Session, current.StepUpWindow())

	response := MFAStatusResponse{
		Enrolled:              ctx.userRecord.MFAEnrolled,
		Required:              db.ShouldEnforceMFA(current, ctx.userRecord),
		Methods:               methodResp,
		TrustedDevices:        trustedResp,
		BackupCodes:           summary,
		RecentStepUpExpiresAt: recentExpires,
		PreferredMethod:       ctx.userRecord.PreferredMFAMethod,
		WebAuthnAvailable:     h.mfaService.IsWebAuthnConfigured(),
		TrustedDeviceTTLDays:  int(current.TrustedDeviceTTL() / (24 * time.Hour)),
	}
	c.JSON(http.StatusOK, response)
}

func filterMFAMethods(methods []*db.MFAMethod, isCLIRequest bool) []MFAMethodResponse {
	methodResp := make([]MFAMethodResponse, 0, len(methods))
	for _, method := range methods {
		if method == nil {
			continue
		}
		// For CLI requests, filter out WebAuthn methods that aren't CLI-capable
		if isCLIRequest && method.Type == "webauthn" && !method.CLICapable {
			continue
		}
		methodResp = append(methodResp, makeMFAMethodResponse(method))
	}
	return methodResp
}

func filterTrustedDevices(devices []*db.TrustedDevice) []TrustedDeviceResponse {
	trustedResp := make([]TrustedDeviceResponse, 0, len(devices))
	for _, device := range devices {
		if device == nil || device.RevokedAt != nil {
			continue
		}
		trustedResp = append(trustedResp, makeTrustedDeviceResponse(device))
	}
	return trustedResp
}

func calculateStepUpExpiration(session *db.UserSession, window time.Duration) *time.Time {
	if session == nil || session.RecentStepUpAt == nil {
		return nil
	}
	expires := session.RecentStepUpAt.Add(window)
	return &expires
}

// DeleteMFAMethod godoc
// @Summary Delete an MFA method
// @Description Removes an existing MFA method for the current user.
// @Tags Auth
// @Param methodID path int true "MFA method ID"
// @Success 200 {object} StatusResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID deleteAuthMfaMethodsMethodID
// @Router /auth/mfa/methods/{methodID} [delete]
func (h *AuthHandler) DeleteMFAMethod(c *gin.Context) {
	if !h.ensureMFAService(c) {
		return
	}

	userCtx, method, ok := h.loadMFAMethodForCurrentUser(c, "methodID")
	if !ok {
		return
	}
	err := h.database.DeleteUserMFAMethod(userCtx.userRecord.ID, method.ID)
	if errors.Is(err, db.ErrMFAMethodNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "mfa method not found"})
		return
	}
	if err != nil {
		log.Printf("failed to delete mfa method %d: %v", method.ID, err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete mfa method"})
		return
	}
	h.auditMFAEvent(c, userCtx.userRecord, mfaAuditEvent{
		scope:        audit.ActionScopeMFAMethod,
		verb:         rbac.ActionDelete.String(),
		resourceType: "mfa_method",
		resource:     strconv.FormatInt(method.ID, 10),
		details:      map[string]interface{}{"type": method.Type, "label": method.Label},
	})

	c.JSON(http.StatusOK, StatusResponse{Status: "deleted"})
}

// UpdateMFAMethod godoc
// @Summary Update MFA method label
// @Description Updates the label of an MFA method
// @Tags Auth
// @Accept json
// @Produce json
// @Param methodID path int true "MFA Method ID"
// @Param request body UpdateMFAMethodRequest true "Update request"
// @Success 200 {object} StatusResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID putAuthMfaMethodsMethodID
// @Router /auth/mfa/methods/{methodID} [put]
func (h *AuthHandler) UpdateMFAMethod(c *gin.Context) {
	if !h.ensureMFAService(c) {
		return
	}

	userCtx, method, ok := h.loadMFAMethodForCurrentUser(c, "methodID")
	if !ok {
		return
	}

	var req UpdateMFAMethodRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	if err := h.database.UpdateMFAMethodLabel(method.ID, req.Label); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update mfa method"})
		return
	}

	// Update CLI capability if provided (WebAuthn only)
	if req.CLICapable != nil && method.Type == "webauthn" {
		if err := h.database.UpdateMFAMethodCLICapable(method.ID, *req.CLICapable); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update mfa method cli capability"})
			return
		}
	}

	h.auditMFAUpdate(c, userCtx.userRecord, method.ID, req.Label)
	c.JSON(http.StatusOK, StatusResponse{Status: "updated"})
}

// TrustCurrentDevice godoc
// @Summary Trust the current device
// @Description Marks the current browser session as trusted by minting a trusted device cookie.
// @Tags Auth
// @Produce json
// @Success 200 {object} VerifyMFAResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postAuthMfaTrustedDevicesTrust
// @Router /auth/mfa/trusted-devices/trust [post]
func (h *AuthHandler) TrustCurrentDevice(c *gin.Context) {
	if !h.ensureMFAService(c) {
		return
	}

	authUser, ok := auth.GetAuthUser(c.Request.Context())
	if !ok || authUser == nil || authUser.IsAPIToken {
		c.JSON(http.StatusForbidden, gin.H{"error": "mfa requires user session"})
		return
	}

	if authUser.Session == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session missing"})
		return
	}
	// The route requires a recent step-up, so the session verified a factor within the window.
	stepUpExpiresAt := calculateStepUpExpiration(authUser.Session, h.stepUpWindow())
	if authUser.Session.MFAVerifiedAt == nil || stepUpExpiresAt == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "mfa_step_up_required"})
		return
	}

	userRecord, err := h.database.GetUser(authUser.Email)
	if err != nil || userRecord == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "user not authorized"})
		return
	}

	payload, err := h.mfaService.MintTrustedDevice(
		userRecord.ID,
		c.ClientIP(),
		c.GetHeader("User-Agent"),
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to trust device"})
		return
	}

	h.setTrustedDeviceCookie(c, payload.Token)
	// Trusting a device verifies no factor, so the session's MFA and step-up times stay as they are.
	if err := h.sessions.AttachTrustedDeviceToSession(authUser.Session.ID, payload.RecordID); err != nil {
		log.Printf("failed attaching trusted device to session: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update session"})
		return
	}
	authUser.Session.TrustedDeviceID = &payload.RecordID

	c.JSON(http.StatusOK, VerifyMFAResponse{
		MFAVerifiedAt:         *authUser.Session.MFAVerifiedAt,
		RecentStepUpExpiresAt: *stepUpExpiresAt,
		TrustedDeviceCookie:   true,
	})
}

// RevokeTrustedDevice godoc
// @Summary Revoke a trusted device
// @Description Revokes a trusted device, requiring MFA on next login from that device.
// @Tags Auth
// @Param deviceID path int true "Trusted device ID"
// @Success 200 {object} StatusResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID deleteAuthMfaTrustedDevicesDeviceID
// @Router /auth/mfa/trusted-devices/{deviceID} [delete]
func (h *AuthHandler) RevokeTrustedDevice(c *gin.Context) {
	userCtx, ok := loadMFAUserContext(c, h.database)
	if !ok {
		return
	}

	deviceID, ok := parseIDParam(c, "deviceID")
	if !ok {
		return
	}

	device, ok := loadTrustedDevice(c, h.database, deviceID, userCtx.userRecord.ID)
	if !ok {
		return
	}

	if device.RevokedAt != nil {
		c.JSON(http.StatusOK, StatusResponse{Status: "revoked"})
		return
	}

	if err := h.database.RevokeTrustedDevice(device.ID, "user_request"); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to revoke trusted device"})
		return
	}

	c.JSON(http.StatusOK, StatusResponse{Status: "revoked"})
}

// UpdatePreferredMFAMethod godoc
// @Summary Update preferred MFA method
// @Description Sets the user's preferred MFA method for sign-in (totp or webauthn)
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body UpdatePreferredMFAMethodRequest true "Preferred method"
// @Success 200 {object} StatusResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID putAuthMfaPreferredMethod
// @Router /auth/mfa/preferred-method [put]
func (h *AuthHandler) UpdatePreferredMFAMethod(c *gin.Context) {
	userCtx, ok := loadMFAUserContext(c, h.database)
	if !ok {
		return
	}

	var req UpdatePreferredMFAMethodRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	if req.PreferredMethod != nil {
		method := *req.PreferredMethod
		if method != "totp" && method != "webauthn" {
			c.JSON(http.StatusBadRequest, gin.H{"error": "preferred_method must be 'totp' or 'webauthn'"})
			return
		}
	}

	if err := h.database.UpdatePreferredMFAMethod(userCtx.userRecord.ID, req.PreferredMethod); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update preferred method"})
		return
	}

	c.JSON(http.StatusOK, StatusResponse{Status: "updated"})
}

func (h *AuthHandler) ensureMFAService(c *gin.Context) bool {
	if h.mfaService != nil {
		return true
	}
	c.JSON(http.StatusNotImplemented, gin.H{"error": "mfa service unavailable"})
	return false
}

func (h *AuthHandler) loadMFAMethodForCurrentUser(
	c *gin.Context,
	paramName string,
) (*mfaUserContext, *db.MFAMethod, bool) {
	userCtx, ok := loadMFAUserContext(c, h.database)
	if !ok {
		return nil, nil, false
	}

	methodID, ok := parseIDParam(c, paramName)
	if !ok {
		return nil, nil, false
	}

	method, ok := loadMFAMethod(c, h.database, methodID, userCtx.userRecord.ID)
	if !ok {
		return nil, nil, false
	}

	return userCtx, method, true
}
