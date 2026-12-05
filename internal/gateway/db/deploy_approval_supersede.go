package db

import (
	"context"
	"database/sql"
	"fmt"
)

// SupersedeDeployApprovalRequests expires the pending requests that newer replaces: those for the same app, branch
// and target API token, created before it. CI raises a request for every passing build, so without this a branch
// leaves a pending request behind for each push, and an approver can't tell which one matters. Approved requests
// are left alone, since one may be deploying. A request with no branch supersedes nothing.
//
// Each expiry's audit event, entry(e), is appended in the same transaction, as in ExpireDeployApprovalRequests. At
// most DeployApprovalExpiryBatchSize requests are expired; any others expire by age.
func (d *Database) SupersedeDeployApprovalRequests(
	newer *DeployApprovalRequest,
	entry func(ExpiredDeployApproval) *AuditLog,
) ([]ExpiredDeployApproval, []*AuditLog, error) {
	if newer == nil || newer.GitBranch == "" {
		return nil, nil, nil
	}
	return d.expireWithAudit("supersede", func(ctx context.Context, tx *sql.Tx) ([]ExpiredDeployApproval, error) {
		rows, err := tx.QueryContext(ctx, d.rebind(`WITH superseded AS (
				SELECT id, status FROM deploy_approval_requests
				WHERE status = ? AND app = ? AND git_branch = ? AND target_api_token_id = ? AND id < ?
				ORDER BY id
				LIMIT ?
				FOR UPDATE SKIP LOCKED
			)
			UPDATE deploy_approval_requests r SET status = ?, updated_at = NOW()
			FROM superseded WHERE r.id = superseded.id
			RETURNING r.id, r.public_id, r.app, r.git_commit_hash, superseded.status`),
			DeployApprovalRequestStatusPending, newer.App, newer.GitBranch, newer.TargetAPITokenID, newer.ID,
			DeployApprovalExpiryBatchSize,
			DeployApprovalRequestStatusExpired,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to supersede deploy approval requests: %w", err)
		}
		return scanExpiredDeployApprovals(rows)
	}, entry)
}
