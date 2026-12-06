package handlers

import "github.com/DocSpring/rack-gateway/internal/gateway/slack"

// SlackAuthorizeResponse is where to send the browser to connect a Slack workspace.
type SlackAuthorizeResponse struct {
	AuthorizationURL string `json:"authorization_url" validate:"required"`
}

// UpdateSlackChannelsRequest replaces the channel action mappings. IntegrationID and PreviousChannelActions are the
// integration and configuration the change was made to: the update is refused if either has changed since, so a
// change made to an older one can't undo another save or change an integration a reconnect has replaced.
type UpdateSlackChannelsRequest struct {
	IntegrationID          int64                  `json:"integration_id"           binding:"required"`
	ChannelActions         map[string]interface{} `json:"channel_actions"          binding:"required"`
	PreviousChannelActions map[string]interface{} `json:"previous_channel_actions" binding:"required"`
}

// SlackChannelsResponse lists the channels the Slack bot can see.
type SlackChannelsResponse struct {
	Channels []slack.Channel `json:"channels" validate:"required"`
}

// TestSlackNotificationRequest names the channel to send a test message to.
type TestSlackNotificationRequest struct {
	ChannelID string `json:"channel_id"`
}

// UpdateSlackAlertSettingsRequest configures the deploy approval alerts.
type UpdateSlackAlertSettingsRequest struct {
	DeployApprovalsEnabled   bool   `json:"deploy_approvals_enabled"`
	DeployApprovalsChannelID string `json:"deploy_approvals_channel_id"`
}
