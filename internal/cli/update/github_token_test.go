package update

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func staticToken(token string) TokenSource {
	return func(context.Context) string { return token }
}

func TestReleaseLookupsSendTheTokenAndDownloadsDont(t *testing.T) {
	auth := map[string]string{}
	client := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth[r.URL.Path] = r.Header.Get("Authorization")
		if r.URL.Path == "/repos/DocSpring/rack-gateway/releases/latest" {
			_, _ = w.Write([]byte(`{"tag_name":"v0.1.29"}`))
			return
		}
		_, _ = w.Write([]byte("asset"))
	}))
	client.Token = staticToken("ghp_test")

	_, err := client.LatestRelease(context.Background())
	require.NoError(t, err)
	_, err = client.Download(context.Background(), "v0.1.29", "asset.tar.gz", 10)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"/repos/DocSpring/rack-gateway/releases/latest":                  "Bearer ghp_test",
		"/DocSpring/rack-gateway/releases/download/v0.1.29/asset.tar.gz": "",
	}, auth)
}

func TestARefusedTokenFallsBackToNoToken(t *testing.T) {
	var auth []string
	client := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "Bad credentials", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"tag_name":"v0.1.29"}`))
	}))
	client.Token = staticToken("ghp_expired")

	rel, err := client.LatestRelease(context.Background())
	require.NoError(t, err)
	require.Equal(t, "v0.1.29", rel.Tag)
	require.Equal(t, []string{"Bearer ghp_expired", ""}, auth)
}

func TestRateLimitErrorsSayWhatHappenedAndWhatToDo(t *testing.T) {
	reset := time.Date(2026, 12, 5, 6, 30, 0, 0, time.UTC)
	client := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
		http.Error(w, "API rate limit exceeded", http.StatusForbidden)
	}))
	resetAt := reset.Local().Format("15:04")

	_, err := client.LatestRelease(context.Background())
	var status *StatusError
	require.True(t, errors.As(err, &status))
	require.True(t, status.RateLimited)
	require.EqualError(t, err, "GitHub's API rate limit for this IP address is used up (403 Forbidden): try again "+
		"after "+resetAt+", or set GH_TOKEN or sign in with \"gh auth login\" so the update uses your GitHub "+
		"account's limit")

	client.Token = staticToken("ghp_test")
	_, err = client.LatestRelease(context.Background())
	require.EqualError(t, err,
		"GitHub's API rate limit for your GitHub token is used up (403 Forbidden): try again after "+resetAt)
	require.NotContains(t, err.Error(), "ghp_test")
}

func TestAForbiddenResponseWithLimitLeftIsNotARateLimit(t *testing.T) {
	client := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "42")
		http.Error(w, "forbidden", http.StatusForbidden)
	}))

	_, err := client.LatestRelease(context.Background())
	require.ErrorContains(t, err, "/releases/latest: 403 Forbidden")
	require.NotContains(t, err.Error(), "rate limit")
}

// fakeGH puts a gh on PATH that prints output for `gh auth token --hostname github.com` and fails otherwise.
func fakeGH(t *testing.T, output string) {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\n" +
		"[ \"$*\" = \"auth token --hostname github.com\" ] || exit 1\n" +
		"printf '%s\\n' '" + output + "'\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "gh"), []byte(script), 0o700)) // #nosec G306 -- test script
	t.Setenv("PATH", dir)
}

func TestGitHubTokenOrder(t *testing.T) {
	fakeGH(t, "gho_from_gh")
	t.Setenv("GH_TOKEN", "ghp_gh_token")
	t.Setenv("GITHUB_TOKEN", "ghp_github_token")
	require.Equal(t, "ghp_gh_token", GitHubToken(context.Background()))

	t.Setenv("GH_TOKEN", "")
	require.Equal(t, "ghp_github_token", GitHubToken(context.Background()))

	t.Setenv("GITHUB_TOKEN", " ")
	require.Equal(t, "gho_from_gh", GitHubToken(context.Background()))
}

func TestGitHubTokenWithoutOne(t *testing.T) {
	t.Setenv("GH_TOKEN", "")
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("PATH", t.TempDir())
	require.Empty(t, GitHubToken(context.Background()))

	fakeGH(t, "two words")
	require.Empty(t, GitHubToken(context.Background()))

	t.Setenv("GH_TOKEN", "ghp_bad\r\nX-Injected: 1")
	require.Empty(t, GitHubToken(context.Background()))
}
