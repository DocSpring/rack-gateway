package handlers

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/DocSpring/rack-gateway/internal/gateway/audit"
	"github.com/DocSpring/rack-gateway/internal/gateway/db"
)

func createOnBranchAndDecode(
	t *testing.T, f *createApprovalFixture, commit, branch string,
) DeployApprovalRequestResponse {
	t.Helper()
	resp := f.createOnBranch(t, commit, branch)
	if resp.StatusCode != http.StatusCreated {
		require.FailNow(t, "the create wasn't accepted", "status %d: %s", resp.StatusCode, responseError(t, resp))
	}
	var got DeployApprovalRequestResponse
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&got))
	return got
}

func storedStatus(t *testing.T, f *createApprovalFixture, publicID string) string {
	t.Helper()
	stored, err := f.handler.database.GetDeployApprovalRequestByPublicID(publicID)
	require.NoError(t, err)
	return stored.Status
}

// A new request for a branch expires the branch's older pending request, audit-logged as superseded by the new
// one. Requests for other branches stay pending.
func TestCreateSupersedesOlderPendingRequestsOnTheBranch(t *testing.T) {
	f := newAutoApproveFixture(t, nil)
	older := createOnBranchAndDecode(t, f, "abc123def4567890abc123def4567890abc123de", "feature/deploy")
	other := createOnBranchAndDecode(t, f, "bbb123def4567890abc123def4567890abc123de", "feature/other")
	newer := createOnBranchAndDecode(t, f, "ccc123def4567890abc123def4567890abc123de", "feature/deploy")

	require.Equal(t, db.DeployApprovalRequestStatusExpired, storedStatus(t, f, older.PublicID))
	require.Equal(t, db.DeployApprovalRequestStatusPending, storedStatus(t, f, other.PublicID))
	require.Equal(t, db.DeployApprovalRequestStatusPending, newer.Status)

	logs, err := f.handler.database.GetAuditLogs(audit.SystemActor, time.Time{}, 10)
	require.NoError(t, err)
	var expiries []*db.AuditLog
	for _, entry := range logs {
		if entry.Action == "deploy_approval_request.expire" {
			expiries = append(expiries, entry)
		}
	}
	require.Len(t, expiries, 1)
	var details map[string]interface{}
	require.NoError(t, json.Unmarshal([]byte(expiries[0].Details), &details))
	require.Equal(t, older.PublicID, details["public_id"])
	require.Equal(t, "superseded", details["reason"])
	require.Equal(t, newer.PublicID, details["superseded_by"])
}
