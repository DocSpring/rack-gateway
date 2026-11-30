package handlers

import (
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/audit"
	"github.com/DocSpring/rack-gateway/internal/gateway/auth/mfa"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

// MobileMFAChallengeRequest asks for a statement of the current mobile session for a device key to sign.
type MobileMFAChallengeRequest struct {
	DeviceKeyID string `json:"device_key_id" binding:"required"`
}

// MobileMFAVerifyRequest carries a device key's signature of a mobile session statement.
type MobileMFAVerifyRequest struct {
	ChallengeID string `json:"challenge_id" binding:"required"`
	// Signature is the base64 ECDSA P-256 signature (ASN.1 DER) over SHA-256 of the statement.
	Signature string `json:"signature" binding:"required"`
}

// MobileMFAVerifyResponse confirms the mobile session is MFA-verified.
type MobileMFAVerifyResponse struct {
	MFAVerified bool `json:"mfa_verified"`
}

// StartMobileMFAChallenge godoc
// @Summary Start verifying a mobile session
// @Description Returns a statement of the current mobile session (device, address, sign-in time) for one of the
// @Description user's confirmed device keys to sign. Only a mobile session can call it.
// @Tags MFA
// @Accept json
// @Produce json
// @Param request body MobileMFAChallengeRequest true "Device key"
// @Success 200 {object} DeviceKeyChallengeResponse
// @Failure 400 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Router /auth/mobile/mfa/challenge [post]
func (h *AuthHandler) StartMobileMFAChallenge(c *gin.Context) {
	ctx, ok := h.mobileMFAContext(c)
	if !ok {
		return
	}
	var req MobileMFAChallengeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	challenge, err := h.mfaService.StartDeviceKeyChallenge(
		ctx.userRecord, strings.TrimSpace(req.DeviceKeyID), mfa.DeviceKeyActionVerifyMobileSession,
		mobileSessionTarget(ctx),
	)
	switch {
	case errors.Is(err, db.ErrDeviceKeyNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device key not found"})
		return
	case errors.Is(err, mfa.ErrDeviceKeyAction):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	case err != nil:
		log.Printf("failed to start mobile session challenge: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to start mobile session challenge"})
		return
	}
	c.JSON(http.StatusOK, DeviceKeyChallengeResponse{
		ChallengeID: challenge.ID,
		Statement:   base64.StdEncoding.EncodeToString(challenge.Statement),
		ExpiresAt:   challenge.ExpiresAt,
	})
}

// VerifyMobileMFA godoc
// @Summary Verify a mobile session with a device key
// @Description Checks a device key's signature of the current mobile session's statement and marks the session
// @Description MFA-verified. It opens no step-up window, and approving or rejecting a deploy still needs a signature
// @Description of its own.
// @Tags MFA
// @Accept json
// @Produce json
// @Param request body MobileMFAVerifyRequest true "Signed challenge"
// @Success 200 {object} MobileMFAVerifyResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 429 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Router /auth/mobile/mfa/verify [post]
func (h *AuthHandler) VerifyMobileMFA(c *gin.Context) {
	ctx, ok := h.mobileMFAContext(c)
	if !ok {
		return
	}
	var req MobileMFAVerifyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(req.Signature))
	if err != nil || len(signature) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "signature must be base64"})
		return
	}
	verified, err := h.mfaService.VerifyDeviceKeySignature(
		ctx.userRecord, strings.TrimSpace(req.ChallengeID), signature, mfa.DeviceKeyActionVerifyMobileSession,
		mobileSessionTarget(ctx), c.ClientIP(), c.GetHeader("User-Agent"), ctx.sessionID,
	)
	if !h.answerMobileVerifyError(c, ctx, err) {
		return
	}
	ok, err = h.database.VerifyMobileSession(*ctx.sessionID, ctx.userRecord.ID)
	if err != nil || !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "session is no longer active"})
		return
	}
	c.Set(mfa.DeviceKeyStatementKey, verified)
	h.auditMFAEvent(c, ctx.userRecord, mfaAuditEvent{
		scope:        audit.ActionScopeDeviceKey,
		verb:         "verify_session",
		resourceType: "session",
		resource:     mobileSessionTarget(ctx),
		details:      stringMapToAny(deviceKeyAuditDetails(c)),
	})
	c.JSON(http.StatusOK, MobileMFAVerifyResponse{MFAVerified: true})
}

// answerMobileVerifyError answers a failed signature check and reports whether verification succeeded.
func (h *AuthHandler) answerMobileVerifyError(c *gin.Context, ctx *mfaContext, err error) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, db.ErrMFAAttemptLimit):
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many failed attempts; try again later"})
	case errors.Is(err, mfa.ErrDeviceKeyAction):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
	default:
		if h.securityNotifier != nil {
			h.securityNotifier.FailedMFAAttempt(
				ctx.userRecord.Email, ctx.userRecord.Name, c.ClientIP(), c.GetHeader("User-Agent"),
			)
		}
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid device key signature"})
	}
	return false
}

// mobileMFAContext loads the MFA context for a mobile session's own verification, refusing every other session.
func (h *AuthHandler) mobileMFAContext(c *gin.Context) (*mfaContext, bool) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return nil, false
	}
	session := ctx.authUser.Session
	if session == nil || ctx.sessionID == nil || session.Channel != db.LoginClientMobile {
		c.JSON(http.StatusForbidden, gin.H{"error": "only a mobile session can verify with a device key"})
		return nil, false
	}
	return ctx, true
}

// mobileSessionTarget is a mobile session statement's target: the session's ID.
func mobileSessionTarget(ctx *mfaContext) string {
	return strconv.FormatInt(*ctx.sessionID, 10)
}

func stringMapToAny(values map[string]string) map[string]interface{} {
	out := make(map[string]interface{}, len(values))
	for k, v := range values {
		out[k] = v
	}
	return out
}
