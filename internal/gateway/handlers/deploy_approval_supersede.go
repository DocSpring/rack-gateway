package handlers

import (
	"fmt"

	"github.com/getsentry/sentry-go"
	"github.com/gin-gonic/gin"

	"github.com/DocSpring/rack-gateway/internal/gateway/audit"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	gtwlog "github.com/DocSpring/rack-gateway/internal/gateway/logging"
)

// supersedeOlderRequests expires the pending requests the new one replaces (same app, branch and API token), each
// with an audit event naming the new request. A failure doesn't fail the new request: the older ones stay pending
// until they expire by age.
func (h *APIHandler) supersedeOlderRequests(c *gin.Context, record *db.DeployApprovalRequest) {
	ctx := c.Request.Context()
	_, events, err := h.database.SupersedeDeployApprovalRequests(record,
		func(expired db.ExpiredDeployApproval) *db.AuditLog {
			return audit.PrepareRequestEntry(ctx, audit.DeployApprovalSupersededEntry(expired, record))
		})
	audit.RecordedRequestEntries(ctx, events, err)
	if err != nil {
		err = fmt.Errorf("deploy approvals: superseding older requests for %s failed: %w", record.PublicID, err)
		gtwlog.Errorf("%v", err)
		sentry.CaptureException(err)
	}
}
