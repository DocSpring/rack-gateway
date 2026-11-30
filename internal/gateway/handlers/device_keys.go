package handlers

import (
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/audit"
	"github.com/DocSpring/rack-gateway/internal/gateway/auth/mfa"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	"github.com/DocSpring/rack-gateway/internal/gateway/rbac"
)

// EnrollDeviceKeyRequest is a phone's new device key.
type EnrollDeviceKeyRequest struct {
	// Label names the phone, e.g. "Nathan's iPhone".
	Label string `json:"label"      binding:"required"`
	// Platform is ios or android.
	Platform string `json:"platform"   binding:"required"`
	// PublicKey is the key's DER SubjectPublicKeyInfo, base64-encoded. Only ECDSA P-256 keys are accepted.
	PublicKey string `json:"public_key" binding:"required"`
}

// EnrollDeviceKeyResponse is the unconfirmed key and the code for the phone to show.
type EnrollDeviceKeyResponse struct {
	DeviceKey db.DeviceKey `json:"device_key"`
	// ConfirmationCode is shown on the phone; the person types it in the web UI to confirm the key.
	ConfirmationCode string `json:"confirmation_code"`
}

// ConfirmDeviceKeyRequest is the code the phone shows.
type ConfirmDeviceKeyRequest struct {
	Code string `json:"code" binding:"required"`
}

// DeviceKeyChallengeRequest asks for a statement for a device key to sign.
type DeviceKeyChallengeRequest struct {
	DeviceKeyID string `json:"device_key_id" binding:"required"`
	// Action is approve or reject.
	Action string `json:"action"        binding:"required"`
}

// DeviceKeyChallengeResponse is a statement for the phone to show and sign.
type DeviceKeyChallengeResponse struct {
	ChallengeID string `json:"challenge_id"`
	// Statement is the exact bytes to sign (ECDSA P-256 over SHA-256), base64-encoded. They are JSON: the phone
	// shows the request from them.
	Statement string    `json:"statement"`
	ExpiresAt time.Time `json:"expires_at" ts_type:"string"`
}

// deviceKeyChallengeActions maps a challenge request's action to the route action the statement names.
var deviceKeyChallengeActions = map[string]string{
	"approve": mfa.DeviceKeyActionApproveDeploy,
	"reject":  mfa.DeviceKeyActionRejectDeploy,
}

// ListDeviceKeys godoc
// @Summary List device keys
// @Description Lists the current user's phone device keys: confirmed ones and one waiting for confirmation.
// @Tags Device Keys
// @Produce json
// @Success 200 {array} db.DeviceKey
// @Failure 401 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Router /device-keys [get]
func (h *AuthHandler) ListDeviceKeys(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}
	keys, err := h.database.ListDeviceKeys(ctx.userRecord.ID)
	if err != nil {
		log.Printf("failed to list device keys: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to list device keys"})
		return
	}
	c.JSON(http.StatusOK, keys)
}

// EnrollDeviceKey godoc
// @Summary Enroll a device key
// @Description Stores a phone's new device key, unconfirmed, and returns a code for the phone to show. The key
// @Description can't sign anything until the person types the code in the web UI (confirm).
// @Tags Device Keys
// @Accept json
// @Produce json
// @Param request body EnrollDeviceKeyRequest true "Device key"
// @Success 201 {object} EnrollDeviceKeyResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Router /device-keys [post]
func (h *AuthHandler) EnrollDeviceKey(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}
	var req EnrollDeviceKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	enrollment, err := h.mfaService.EnrollDeviceKey(
		ctx.userRecord, ctx.sessionID, req.Label, req.Platform, req.PublicKey,
	)
	switch {
	case errors.Is(err, mfa.ErrInvalidDeviceKey):
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	case errors.Is(err, mfa.ErrDeviceKeysUnavailable):
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": err.Error()})
		return
	case errors.Is(err, db.ErrDeviceKeyExists):
		c.JSON(http.StatusConflict, gin.H{"error": "this key is already enrolled"})
		return
	case err != nil:
		log.Printf("failed to enroll device key: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to enroll device key"})
		return
	}
	h.auditDeviceKeyEvent(c, ctx.userRecord, rbac.ActionCreate.String(), enrollment.Key)
	c.JSON(http.StatusCreated, EnrollDeviceKeyResponse{
		DeviceKey:        *enrollment.Key,
		ConfirmationCode: enrollment.ConfirmationCode,
	})
}

// ConfirmDeviceKey godoc
// @Summary Confirm a device key
// @Description Confirms the current user's unconfirmed device key with the code the phone shows. Needs MFA on the
// @Description request. Five wrong codes delete the key.
// @Tags Device Keys
// @Accept json
// @Produce json
// @Param id path string true "Device key ID"
// @Param request body ConfirmDeviceKeyRequest true "Confirmation code"
// @Success 200 {object} db.DeviceKey
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Router /device-keys/{id}/confirm [post]
func (h *AuthHandler) ConfirmDeviceKey(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}
	var req ConfirmDeviceKeyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	key, err := h.mfaService.ConfirmDeviceKey(ctx.userRecord, c.Param("id"), req.Code)
	switch {
	case errors.Is(err, db.ErrDeviceKeyNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device key not found or expired; enroll the phone again"})
		return
	case errors.Is(err, db.ErrDeviceKeyConfirmed):
		c.JSON(http.StatusConflict, gin.H{"error": "device key is already confirmed"})
		return
	case errors.Is(err, db.ErrDeviceKeyCodeMismatch):
		c.JSON(http.StatusBadRequest, gin.H{"error": "the code doesn't match the one on the phone"})
		return
	case err != nil:
		log.Printf("failed to confirm device key: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to confirm device key"})
		return
	}
	h.auditDeviceKeyEvent(c, ctx.userRecord, "confirm", key)
	c.JSON(http.StatusOK, key)
}

// DeleteDeviceKey godoc
// @Summary Remove a device key
// @Description Removes one of the current user's device keys, confirmed or not.
// @Tags Device Keys
// @Produce json
// @Param id path string true "Device key ID"
// @Success 200 {object} StatusResponse
// @Failure 401 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Router /device-keys/{id} [delete]
func (h *AuthHandler) DeleteDeviceKey(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}
	key, err := h.database.DeleteDeviceKey(ctx.userRecord.ID, c.Param("id"))
	if errors.Is(err, db.ErrDeviceKeyNotFound) {
		c.JSON(http.StatusNotFound, gin.H{"error": "device key not found"})
		return
	}
	if err != nil {
		log.Printf("failed to delete device key: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete device key"})
		return
	}
	h.auditDeviceKeyEvent(c, ctx.userRecord, rbac.ActionDelete.String(), key)
	c.JSON(http.StatusOK, StatusResponse{Status: "deleted"})
}

// StartDeviceKeyChallenge godoc
// @Summary Get a statement for a device key to sign
// @Description Returns a statement of the deploy approval request for one of the current user's device keys to
// @Description sign, to approve or reject it. Send the signature with the approve or reject request.
// @Tags Device Keys
// @Accept json
// @Produce json
// @Param id path string true "Deploy approval request public ID"
// @Param request body DeviceKeyChallengeRequest true "Device key and action"
// @Success 200 {object} DeviceKeyChallengeResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 500 {object} ErrorResponse
// @Security SessionCookie
// @Router /deploy-approval-requests/{id}/device-key-challenge [post]
func (h *AuthHandler) StartDeviceKeyChallenge(c *gin.Context) {
	ctx, ok := h.getMFAContext(c)
	if !ok {
		return
	}
	var req DeviceKeyChallengeRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	action, ok := deviceKeyChallengeActions[strings.TrimSpace(req.Action)]
	if !ok {
		c.JSON(http.StatusBadRequest, gin.H{"error": "action must be approve or reject"})
		return
	}
	challenge, err := h.mfaService.StartDeviceKeyChallenge(ctx.userRecord, req.DeviceKeyID, action, c.Param("id"))
	switch {
	case errors.Is(err, db.ErrDeviceKeyNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "device key not found"})
		return
	case errors.Is(err, db.ErrDeployApprovalRequestNotFound):
		c.JSON(http.StatusNotFound, gin.H{"error": "deploy approval request not found"})
		return
	case errors.Is(err, mfa.ErrDeviceKeyAction):
		c.JSON(http.StatusForbidden, gin.H{"error": err.Error()})
		return
	case err != nil:
		log.Printf("failed to start device key challenge: %v", err)
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to start device key challenge"})
		return
	}
	c.JSON(http.StatusOK, DeviceKeyChallengeResponse{
		ChallengeID: challenge.ID,
		Statement:   base64.StdEncoding.EncodeToString(challenge.Statement),
		ExpiresAt:   challenge.ExpiresAt,
	})
}

func (h *AuthHandler) auditDeviceKeyEvent(c *gin.Context, user *db.User, verb string, key *db.DeviceKey) {
	h.auditMFAEvent(c, user, mfaAuditEvent{
		scope:        audit.ActionScopeDeviceKey,
		verb:         verb,
		resourceType: "device_key",
		resource:     key.PublicID,
		details:      map[string]interface{}{"label": key.Label, "platform": key.Platform},
	})
}
