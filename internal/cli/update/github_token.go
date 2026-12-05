package update

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// TokenSource returns a GitHub token for the release lookups, or "" to make them without one.
type TokenSource func(ctx context.Context) string

// ghTokenTimeout bounds `gh auth token`, which reads gh's stored sign-in.
const ghTokenTimeout = 5 * time.Second

// GitHubToken returns the token in GH_TOKEN, else GITHUB_TOKEN (the order gh uses), else the one gh is signed in
// with, else "". GitHub allows 60 API requests an hour per IP address without a token, which machines sharing an
// address (an office, a VPN, CI) can use up; a token gets its own limit. The token is only ever sent to GitHub's
// API, never printed.
func GitHubToken(ctx context.Context) string {
	for _, name := range []string{"GH_TOKEN", "GITHUB_TOKEN"} {
		if token := validToken(os.Getenv(name)); token != "" {
			return token
		}
	}
	return ghAuthToken(ctx)
}

func ghAuthToken(ctx context.Context) string {
	path, err := exec.LookPath("gh")
	if err != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, ghTokenTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "auth", "token", "--hostname", "github.com").Output()
	if err != nil {
		return ""
	}
	return validToken(string(out))
}

// validToken returns the token without surrounding whitespace, or "" when it isn't one printable ASCII word, so
// nothing else can reach the Authorization header.
func validToken(token string) string {
	token = strings.TrimSpace(token)
	for _, r := range token {
		if r <= ' ' || r > '~' {
			return ""
		}
	}
	return token
}
