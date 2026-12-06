package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/audit"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	jobverifyaudit "github.com/DocSpring/rack-gateway/internal/gateway/jobs/verifyaudit"
	gtwlog "github.com/DocSpring/rack-gateway/internal/gateway/logging"
	"github.com/DocSpring/rack-gateway/internal/gateway/rbac"
	"github.com/DocSpring/rack-gateway/internal/gateway/slack"
)

// Default channel action mappings for new integrations
var defaultChannelActions = map[string]interface{}{
	"security": map[string]interface{}{
		"id":   nil,
		"name": "#security",
		"actions": []string{
			audit.BuildAction(audit.ActionScopeLogin, audit.ActionVerbComplete),
			audit.ActionScopeLogin + ".*_failed", // Matches oauth_failed, user_not_authorized, etc.
			audit.ActionScopeMFAMethod + ".*",    // MFA enrollment events
			audit.ActionMFAVerifyFailed,          // Failed MFA verifications
			audit.BuildAction(rbac.ResourceUser.String(), audit.ActionVerbUpdateRoles),
			audit.ActionScopeAPIToken + ".*", // Matches all API token actions
			// Protected env var changes (env.set_protected, env.unset_protected) and refused attempts to make them
			rbac.ResourceEnv.String() + ".*_protected",
			// The scheduled audit log verification failing, and passing again
			jobverifyaudit.AlertActionPattern,
		},
	},
	"infrastructure": map[string]interface{}{
		"id":   nil,
		"name": "#infrastructure",
		"actions": []string{
			rbac.ResourceDeployApprovalRequest.String() + ".*", // Matches all deploy approval actions
			audit.BuildAction(rbac.ResourceRelease.String(), rbac.ActionPromote.String()),
		},
	},
}

// SlackOAuthAuthorizeHandler initiates the Slack OAuth flow
// @Summary Start connecting a Slack workspace
// @Tags integrations
// @Produce json
// @Success 200 {object} SlackAuthorizeResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 503 {object} ErrorResponse "Slack integration not configured"
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postIntegrationsSlackOauthAuthorize
// @Router /integrations/slack/oauth/authorize [post]
func (h *AdminHandler) SlackOAuthAuthorizeHandler(c *gin.Context) {
	if h.config.SlackClientID == "" || h.config.SlackClientSecret == "" {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "Slack integration not configured"})
		return
	}

	if !h.enforceIntegrationPermission(c, rbac.ActionManage) {
		return
	}

	// Generate state token for CSRF protection
	stateBytes := make([]byte, 32)
	if _, err := rand.Read(stateBytes); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to generate state"})
		return
	}
	state := base64.URLEncoding.EncodeToString(stateBytes)
	slackOAuthStates.Put(state, oauthStateOwnerFor(c.Request.Context(), c.GetString("user_email")))

	redirectURI := h.slackRedirectURI()

	// Build Slack authorization URL
	authURL := fmt.Sprintf(
		"https://slack.com/oauth/v2/authorize?client_id=%s&scope=%s&redirect_uri=%s&state=%s",
		url.QueryEscape(h.config.SlackClientID),
		url.QueryEscape("channels:read,chat:write"),
		url.QueryEscape(redirectURI),
		url.QueryEscape(state),
	)

	c.JSON(http.StatusOK, SlackAuthorizeResponse{AuthorizationURL: authURL})
}

// SlackOAuthCallbackHandler handles the OAuth callback from Slack
// @Summary Finish connecting a Slack workspace
// @Description Slack sends the browser here. The state must be one this user's session started.
// @Tags integrations
// @Param code query string true "Authorization code"
// @Param state query string true "State from the authorize request"
// @Param error query string false "Error from Slack"
// @Success 302 {string} string "Redirect to the integrations page"
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Security SessionCookie
// @Security BearerToken
// @ID getIntegrationsSlackOauthCallback
// @Router /integrations/slack/oauth/callback [get]
func (h *AdminHandler) SlackOAuthCallbackHandler(c *gin.Context) {
	code := c.Query("code")
	state := c.Query("state")
	errorParam := c.Query("error")

	if errorParam != "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("Slack OAuth error: %s", errorParam)})
		return
	}

	if code == "" || state == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "missing code or state"})
		return
	}

	// The state must be one this user's session started, so a link carrying another flow's state and code can't
	// connect a workspace the user didn't choose.
	if !slackOAuthStates.Take(state, oauthStateOwnerFor(c.Request.Context(), c.GetString("user_email"))) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid state token"})
		return
	}

	redirectURI := h.slackRedirectURI() // must match the authorization request

	// Exchange code for access token
	oauthResp, err := slack.ExchangeOAuthCode(h.config.SlackClientID, h.config.SlackClientSecret, code, redirectURI)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("OAuth exchange failed: %v", err)})
		return
	}

	// Get current user for created_by tracking
	userEmail := strings.TrimSpace(c.GetString("user_email"))
	var createdByUserID *int64
	if userEmail != "" {
		if user, err := h.database.GetUser(userEmail); err == nil && user != nil {
			createdByUserID = &user.ID
		}
	}

	// Replace any existing integration with this workspace and the default channel mappings, in one transaction:
	// if it can't be saved, the existing one stays connected. The database encrypts the token.
	_, err = h.database.ReplaceSlackIntegration(
		oauthResp.Team.ID,
		oauthResp.Team.Name,
		oauthResp.AccessToken,
		oauthResp.BotUserID,
		oauthResp.Scope,
		defaultChannelActions,
		createdByUserID,
	)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save integration"})
		return
	}

	// Redirect to integrations page
	c.Redirect(http.StatusFound, "/app/integrations?slack=connected")
}

// GetSlackIntegrationHandler retrieves the current Slack integration
// @Summary Get Slack integration
// @Tags integrations
// @Produce json
// @Success 200 {object} db.SlackIntegration
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Security SessionCookie
// @Security BearerToken
// @ID getIntegrationsSlack
// @Router /integrations/slack [get]
func (h *AdminHandler) GetSlackIntegrationHandler(c *gin.Context) {
	if !h.enforceIntegrationPermission(c, rbac.ActionRead) {
		return
	}

	integration := h.loadSlackIntegration(c)
	if integration == nil {
		return
	}

	c.JSON(http.StatusOK, integration)
}

// UpdateSlackChannelsHandler updates the channel action mappings
// @Summary Update the Slack channel mappings
// @Tags integrations
// @Accept json
// @Produce json
// @Param request body UpdateSlackChannelsRequest true "Channel mappings"
// @Success 200 {object} SuccessResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Failure 409 {object} ErrorResponse "The mappings changed since they were loaded"
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID putIntegrationsSlackChannels
// @Router /integrations/slack/channels [put]
func (h *AdminHandler) UpdateSlackChannelsHandler(c *gin.Context) {
	if !h.enforceIntegrationPermission(c, rbac.ActionManage) {
		return
	}

	var req UpdateSlackChannelsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	err := h.database.UpdateSlackIntegrationChannels(req.IntegrationID, req.PreviousChannelActions, req.ChannelActions)
	switch {
	case errors.Is(err, db.ErrNoSlackIntegration):
		c.JSON(http.StatusNotFound, gin.H{"error": "no Slack integration configured"})
		return
	case errors.Is(err, db.ErrSlackChannelsChanged):
		c.JSON(http.StatusConflict, gin.H{
			"error": "slack_channels_changed",
			"message": "The channel configuration changed since it was loaded. " +
				"Showing the latest; make your change again.",
		})
		return
	case err != nil:
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update channels"})
		return
	}

	c.JSON(http.StatusOK, SuccessResponse{Success: true})
}

// DeleteSlackIntegrationHandler removes the Slack integration
// @Summary Disconnect Slack
// @Tags integrations
// @Produce json
// @Success 200 {object} SuccessResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID deleteIntegrationsSlack
// @Router /integrations/slack [delete]
func (h *AdminHandler) DeleteSlackIntegrationHandler(c *gin.Context) {
	if !h.enforceIntegrationPermission(c, rbac.ActionManage) {
		return
	}

	if err := h.database.DeleteSlackIntegration(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to delete integration"})
		return
	}

	c.JSON(http.StatusOK, SuccessResponse{Success: true})
}

// ListSlackChannelsHandler lists available Slack channels
// @Summary List Slack channels
// @Tags integrations
// @Produce json
// @Success 200 {object} SlackChannelsResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Security SessionCookie
// @Security BearerToken
// @ID getIntegrationsSlackChannelsList
// @Router /integrations/slack/channels/list [get]
func (h *AdminHandler) ListSlackChannelsHandler(c *gin.Context) {
	if !h.enforceIntegrationPermission(c, rbac.ActionRead) {
		return
	}

	integration := h.loadSlackIntegration(c)
	if integration == nil {
		return
	}

	client := h.createSlackClient(c, integration)
	if client == nil {
		return
	}

	channels, err := client.ListChannels()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("failed to list channels: %v", err)})
		return
	}

	c.JSON(http.StatusOK, SlackChannelsResponse{Channels: channels})
}

// TestSlackNotificationHandler sends a test notification
// @Summary Send a test Slack message
// @Tags integrations
// @Accept json
// @Produce json
// @Param request body TestSlackNotificationRequest true "Channel"
// @Success 200 {object} SuccessResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID postIntegrationsSlackTest
// @Router /integrations/slack/test [post]
func (h *AdminHandler) TestSlackNotificationHandler(c *gin.Context) {
	if !h.enforceIntegrationPermission(c, rbac.ActionManage) {
		return
	}

	var req TestSlackNotificationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		gtwlog.Warnf("slack test notification: invalid JSON request: %v", err)
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	if req.ChannelID == "" {
		gtwlog.Warnf("slack test notification: empty channel_id in request")
		c.JSON(http.StatusBadRequest, gin.H{"error": "channel_id is required"})
		return
	}

	integration := h.loadSlackIntegration(c)
	if integration == nil {
		gtwlog.Warnf("slack test notification: no Slack integration configured")
		return
	}

	client := h.createSlackClient(c, integration)
	if client == nil {
		gtwlog.Errorf("slack test notification: failed to create Slack client")
		return
	}

	gtwlog.Infof("slack test notification: sending test message to channel %s", req.ChannelID)
	text, blocks := slack.TestMessage(h.config.GatewayIdentity())
	err := client.PostMessage(req.ChannelID, text, blocks)
	if err != nil {
		gtwlog.Errorf("slack test notification: failed to send message: %v", err)

		// Provide user-friendly error messages for common Slack API errors
		errMsg := err.Error()
		if strings.Contains(errMsg, "not_in_channel") {
			c.JSON(
				http.StatusBadRequest,
				gin.H{"error": "Bot is not in the channel. Invite the bot with: /invite @Rack Gateway"},
			)
			return
		}
		if strings.Contains(errMsg, "channel_not_found") {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Channel not found"})
			return
		}
		if strings.Contains(errMsg, "is_archived") {
			c.JSON(http.StatusBadRequest, gin.H{"error": "Channel is archived"})
			return
		}

		c.JSON(http.StatusInternalServerError, gin.H{"error": fmt.Sprintf("Failed to send message: %v", err)})
		return
	}

	gtwlog.Infof("slack test notification: successfully sent test message to channel %s", req.ChannelID)
	c.JSON(http.StatusOK, SuccessResponse{Success: true})
}

// UpdateSlackAlertSettingsHandler updates deploy approval alert configuration
// @Summary Update the Slack deploy approval alerts
// @Tags integrations
// @Accept json
// @Produce json
// @Param request body UpdateSlackAlertSettingsRequest true "Alert settings"
// @Success 200 {object} SuccessResponse
// @Failure 400 {object} ErrorResponse
// @Failure 401 {object} ErrorResponse
// @Failure 403 {object} ErrorResponse
// @Failure 404 {object} ErrorResponse
// @Security SessionCookie && CSRFToken
// @Security BearerToken
// @ID putIntegrationsSlackAlerts
// @Router /integrations/slack/alerts [put]
func (h *AdminHandler) UpdateSlackAlertSettingsHandler(c *gin.Context) {
	if !h.enforceIntegrationPermission(c, rbac.ActionManage) {
		return
	}

	var req UpdateSlackAlertSettingsRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}

	// Validate channel ID format if provided
	if req.DeployApprovalsChannelID != "" && !strings.HasPrefix(req.DeployApprovalsChannelID, "C") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid channel ID format"})
		return
	}

	err := h.database.UpdateSlackAlertSettings(req.DeployApprovalsEnabled, req.DeployApprovalsChannelID)
	if err != nil {
		if errors.Is(err, db.ErrNoSlackIntegration) {
			c.JSON(http.StatusNotFound, gin.H{"error": "no Slack integration configured"})
			return
		}
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to update alert settings"})
		return
	}

	c.JSON(http.StatusOK, SuccessResponse{Success: true})
}

// slackRedirectURI is the OAuth callback registered with Slack. It comes from DOMAIN, never the request's Host.
func (h *AdminHandler) slackRedirectURI() string {
	return h.config.PublicURL() + "/api/v1/integrations/slack/oauth/callback"
}
