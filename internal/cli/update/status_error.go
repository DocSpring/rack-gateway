package update

import (
	"fmt"
	"net/http"
	"strconv"
	"time"
)

// StatusError is a GitHub response other than 200 OK.
type StatusError struct {
	Endpoint string
	Code     int
	Status   string
	// RateLimited is set when GitHub refused the request because its API rate limit is used up.
	RateLimited bool
	// Reset is when the rate limit resets, if GitHub said.
	Reset time.Time
	// WithToken is set when the request carried a GitHub token.
	WithToken bool
}

func newStatusError(endpoint string, resp *http.Response, withToken bool) *StatusError {
	err := &StatusError{Endpoint: endpoint, Code: resp.StatusCode, Status: resp.Status, WithToken: withToken}
	// GitHub answers 403 or 429 with X-RateLimit-Remaining: 0 for the hourly limit, and 429 for secondary limits.
	if resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusForbidden && resp.Header.Get("X-RateLimit-Remaining") == "0") {
		err.RateLimited = true
	}
	if reset, parseErr := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); parseErr == nil {
		err.Reset = time.Unix(reset, 0)
	}
	return err
}

func (e *StatusError) Error() string {
	if !e.RateLimited {
		return fmt.Sprintf("GET %s: %s", e.Endpoint, e.Status)
	}
	when := "later"
	if !e.Reset.IsZero() {
		when = "after " + e.Reset.Local().Format("15:04")
	}
	if e.WithToken {
		return fmt.Sprintf("GitHub's API rate limit for your GitHub token is used up (%s): try again %s",
			e.Status, when)
	}
	return fmt.Sprintf("GitHub's API rate limit for this IP address is used up (%s): try again %s, or set GH_TOKEN "+
		"or sign in with \"gh auth login\" so the update uses your GitHub account's limit", e.Status, when)
}
