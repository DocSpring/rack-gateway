package db_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	gwdb "github.com/DocSpring/rack-gateway/internal/gateway/db"
	"github.com/DocSpring/rack-gateway/internal/gateway/testutil/dbtest"
)

func newTestSession(t *testing.T, database *gwdb.Database, user *gwdb.User, channel string) *gwdb.UserSession {
	t.Helper()
	sum := sha256.Sum256([]byte(channel + time.Now().Format(time.RFC3339Nano)))
	session, err := database.CreateUserSession(user, hex.EncodeToString(sum[:]),
		time.Now().Add(time.Hour), channel, "", "", "", "", nil, nil)
	require.NoError(t, err)
	return session
}

// Only the user's own live mobile session is verified by a device key.
func TestVerifyMobileSessionOnlyVerifiesTheUsersLiveMobileSession(t *testing.T) {
	database := dbtest.NewDatabase(t)
	user, err := database.CreateUser("phone@example.com", "Phone User", []string{"admin"})
	require.NoError(t, err)
	other, err := database.CreateUser("other@example.com", "Other User", []string{"admin"})
	require.NoError(t, err)

	web := newTestSession(t, database, user, "web")
	cli := newTestSession(t, database, user, "cli")
	othersPhone := newTestSession(t, database, other, gwdb.LoginClientMobile)
	revoked := newTestSession(t, database, user, gwdb.LoginClientMobile)
	_, err = database.RevokeUserSession(revoked.ID, nil)
	require.NoError(t, err)
	for name, session := range map[string]*gwdb.UserSession{
		"web": web, "cli": cli, "another user's phone": othersPhone, "revoked": revoked,
	} {
		verified, err := database.VerifyMobileSession(session.ID, user.ID)
		require.NoError(t, err)
		require.False(t, verified, name)
	}

	phone := newTestSession(t, database, user, gwdb.LoginClientMobile)
	verified, err := database.VerifyMobileSession(phone.ID, user.ID)
	require.NoError(t, err)
	require.True(t, verified)
	loaded, err := database.GetSessionByID(phone.ID)
	require.NoError(t, err)
	require.NotNil(t, loaded.MFAVerifiedAt)
	require.Nil(t, loaded.RecentStepUpAt)
}

// A login code only makes a session for the kind of client that started the login.
func TestALoginCodeOnlyRedeemsForItsClient(t *testing.T) {
	database := dbtest.NewDatabase(t)
	require.NoError(t, database.CreateCLILoginState(gwdb.NewCLILogin{
		State: "mobile-login", Client: gwdb.LoginClientMobile,
	}))
	// A mobile login has no browser to bind
	bound, err := database.BindCLILoginBrowser("mobile-login", "binding", "phone@example.com", "Phone User")
	require.NoError(t, err)
	require.False(t, bound)

	stored, err := database.CompleteMobileLogin("mobile-login", "phone@example.com", "Phone User", "code-hash")
	require.NoError(t, err)
	require.True(t, stored)
	stored, err = database.CompleteMobileLogin("mobile-login", "someone@example.com", "Someone", "other-hash")
	require.NoError(t, err)
	require.False(t, stored, "a mobile login is signed in to once")

	record, err := database.ConsumeCLILoginCode("code-hash", gwdb.LoginClientCLI)
	require.NoError(t, err)
	require.Nil(t, record)
	record, err = database.ConsumeCLILoginCode("code-hash", gwdb.LoginClientMobile)
	require.NoError(t, err)
	require.NotNil(t, record)
	require.Equal(t, "phone@example.com", record.LoginEmail.String)

	// A CLI login can't be completed as a mobile one
	require.NoError(t, database.CreateCLILoginState(gwdb.NewCLILogin{State: "cli-login"}))
	stored, err = database.CompleteMobileLogin("cli-login", "phone@example.com", "Phone User", "cli-hash")
	require.NoError(t, err)
	require.False(t, stored)
}
