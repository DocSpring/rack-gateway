package db_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	gwdb "github.com/DocSpring/rack-gateway/internal/gateway/db"
	"github.com/DocSpring/rack-gateway/internal/gateway/testutil/dbtest"
)

// A login code only makes a session for the kind of client that started the login.
func TestALoginCodeOnlyRedeemsForItsClient(t *testing.T) {
	database := dbtest.NewDatabase(t)
	require.NoError(t, database.CreateCLILoginState(gwdb.NewCLILogin{
		State: "mobile-login", Client: gwdb.LoginClientMobile,
	}))
	// A mobile login verifies MFA in the browser that signed in, like a CLI login
	bound, err := database.BindCLILoginBrowser("mobile-login", "binding", "phone@example.com", "Phone User")
	require.NoError(t, err)
	require.True(t, bound)
	require.NoError(t, database.MarkCLILoginVerified("mobile-login", nil))
	stored, err := database.SetCLILoginCode("mobile-login", "code-hash")
	require.NoError(t, err)
	require.True(t, stored)

	record, err := database.ConsumeCLILoginCode("code-hash", gwdb.LoginClientCLI)
	require.NoError(t, err)
	require.Nil(t, record)
	record, err = database.ConsumeCLILoginCode("code-hash", gwdb.LoginClientMobile)
	require.NoError(t, err)
	require.NotNil(t, record)
	require.Equal(t, "phone@example.com", record.LoginEmail.String)
	require.True(t, record.MFAVerifiedAt.Valid)
}
