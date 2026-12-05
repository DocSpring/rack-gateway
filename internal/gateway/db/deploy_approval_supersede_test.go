package db_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	gwdb "github.com/DocSpring/rack-gateway/internal/gateway/db"
)

func requestFor(
	t *testing.T, database *gwdb.Database, userID, tokenID int64, app, branch string, commit byte,
) *gwdb.DeployApprovalRequest {
	t.Helper()
	request, err := database.CreateDeployApprovalRequest(
		"Deploy "+app, app, strings.Repeat(string(commit), 40), branch, "", nil, userID, nil, tokenID,
	)
	require.NoError(t, err)
	return request
}

func statusOf(t *testing.T, database *gwdb.Database, request *gwdb.DeployApprovalRequest) string {
	t.Helper()
	reloaded, err := database.GetDeployApprovalRequest(request.ID)
	require.NoError(t, err)
	return reloaded.Status
}

// A new request expires the older pending ones for the same app, branch and token, each with an audit event, and
// leaves every other request alone.
func TestSupersedeDeployApprovalRequestsExpiresOlderPendingOnTheSameBranch(t *testing.T) {
	database, userID, tokenID := newApprovalTestFixture(t)
	otherToken, err := database.CreateAPIToken(strings.Repeat("e", 64), "other-ci", userID, nil, nil, nil)
	require.NoError(t, err)

	older := requestFor(t, database, userID, tokenID, "docspring", "feature", 'a')
	approved := requestFor(t, database, userID, tokenID, "docspring", "feature", 'b')
	_, err = database.ApproveDeployApprovalRequest(approved.ID, userID, time.Now().Add(time.Hour), "", 0)
	require.NoError(t, err)
	otherApp := requestFor(t, database, userID, tokenID, "api-proxy", "feature", 'a')
	otherBranch := requestFor(t, database, userID, tokenID, "docspring", "other", 'c')
	otherTokenRequest := requestFor(t, database, userID, otherToken.ID, "docspring", "feature", 'a')
	newer := requestFor(t, database, userID, tokenID, "docspring", "feature", 'd')

	expired, events, err := database.SupersedeDeployApprovalRequests(newer, expiryEvent)
	require.NoError(t, err)
	require.Len(t, expired, 1)
	require.Equal(t, older.ID, expired[0].ID)
	require.Equal(t, gwdb.DeployApprovalRequestStatusPending, expired[0].PreviousStatus)
	require.Len(t, events, 1)
	require.NotZero(t, events[0].ID)

	require.Equal(t, gwdb.DeployApprovalRequestStatusExpired, statusOf(t, database, older))
	require.Equal(t, gwdb.DeployApprovalRequestStatusApproved, statusOf(t, database, approved))
	for _, untouched := range []*gwdb.DeployApprovalRequest{otherApp, otherBranch, otherTokenRequest, newer} {
		require.Equal(t, gwdb.DeployApprovalRequestStatusPending, statusOf(t, database, untouched))
	}

	logs, err := database.GetAuditLogs("system", time.Time{}, 10)
	require.NoError(t, err)
	require.Len(t, logs, 1)
	require.Equal(t, fmt.Sprintf("%d", older.ID), logs[0].Resource)
}

// A request with no branch has nothing to supersede.
func TestSupersedeDeployApprovalRequestsNeedsABranch(t *testing.T) {
	database, userID, tokenID := newApprovalTestFixture(t)
	older := requestFor(t, database, userID, tokenID, "docspring", "", 'a')
	newer := requestFor(t, database, userID, tokenID, "docspring", "", 'b')

	expired, events, err := database.SupersedeDeployApprovalRequests(newer, expiryEvent)
	require.NoError(t, err)
	require.Empty(t, expired)
	require.Empty(t, events)
	require.Equal(t, gwdb.DeployApprovalRequestStatusPending, statusOf(t, database, older))
}

// A request is never superseded without its audit event.
func TestSupersedeDeployApprovalRequestsExpiresNothingWithoutItsAuditEvent(t *testing.T) {
	database, userID, tokenID := newApprovalTestFixture(t)
	older := requestFor(t, database, userID, tokenID, "docspring", "feature", 'a')
	newer := requestFor(t, database, userID, tokenID, "docspring", "feature", 'b')
	_, err := database.DB().Exec(`ALTER FUNCTION audit.append_audit_event RENAME TO append_audit_event_unavailable`)
	require.NoError(t, err)

	expired, _, err := database.SupersedeDeployApprovalRequests(newer, expiryEvent)
	require.ErrorIs(t, err, gwdb.ErrAuditAppend)
	require.Empty(t, expired)
	require.Equal(t, gwdb.DeployApprovalRequestStatusPending, statusOf(t, database, older))
}
