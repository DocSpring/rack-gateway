package mfa

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/DocSpring/rack-gateway/internal/gateway/db"
	"github.com/DocSpring/rack-gateway/internal/gateway/testutil/dbtest"
)

const deviceKeyTestOrigin = "https://gateway.example.com"

type deviceKeyFixture struct {
	service  *Service
	database *db.Database
	user     *db.User
	private  *ecdsa.PrivateKey
	key      *db.DeviceKey
	tokenID  int64
}

// newDeviceKeyFixture enrolls and confirms a P-256 device key for an admin.
func newDeviceKeyFixture(t *testing.T) *deviceKeyFixture {
	t.Helper()
	database := dbtest.NewDatabase(t)
	service, err := NewService(
		database, "Test Gateway", nil, []byte("pepper"), "", "", "gateway.example.com", deviceKeyTestOrigin, nil,
	)
	require.NoError(t, err)
	user, err := database.CreateUser("phone@example.com", "Phone User", []string{"admin"})
	require.NoError(t, err)
	token, err := database.CreateAPIToken("device-key-test-hash", "ci", user.ID, []string{"deployer"}, nil, nil)
	require.NoError(t, err)

	f := &deviceKeyFixture{service: service, database: database, user: user, tokenID: token.ID}
	f.private = newP256Key(t)
	enrollment, err := service.EnrollDeviceKey(
		user,
		nil,
		"Test iPhone",
		"ios",
		encodeDeviceKey(t, &f.private.PublicKey),
	)
	require.NoError(t, err)
	f.key, err = service.ConfirmDeviceKey(user, enrollment.Key.PublicID, enrollment.ConfirmationCode)
	require.NoError(t, err)
	return f
}

func newP256Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func encodeDeviceKey(t *testing.T, public any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(der)
}

func (f *deviceKeyFixture) request(t *testing.T, message string) *db.DeployApprovalRequest {
	t.Helper()
	buf := make([]byte, 20)
	_, err := rand.Read(buf)
	require.NoError(t, err)
	commit := hex.EncodeToString(buf)
	request, err := f.database.CreateDeployApprovalRequest(
		message, "web", commit, "main", "https://github.com/acme/web/pull/7", []byte("{}"), f.user.ID, nil, f.tokenID,
	)
	require.NoError(t, err)
	return request
}

func (f *deviceKeyFixture) sign(t *testing.T, statement []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(statement)
	signature, err := ecdsa.SignASN1(rand.Reader, f.private, digest[:])
	require.NoError(t, err)
	return signature
}

func (f *deviceKeyFixture) verify(
	t *testing.T, challenge *DeviceKeyChallenge, signature []byte, action, target string,
) (*VerifiedDeviceKeyStatement, error) {
	t.Helper()
	return f.service.VerifyDeviceKeySignature(f.user, challenge.ID, signature, action, target, "127.0.0.1", "test", nil)
}

// challenge starts a challenge to approve target.
func (f *deviceKeyFixture) challenge(t *testing.T, target string) *DeviceKeyChallenge {
	t.Helper()
	challenge, err := f.service.StartDeviceKeyChallenge(f.user, f.key.PublicID, DeviceKeyActionApproveDeploy, target)
	require.NoError(t, err)
	return challenge
}

func TestEnrollDeviceKeyRejectsBadKeys(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	good := encodeDeviceKey(t, &newP256Key(t).PublicKey)

	cases := map[string]struct{ label, platform, key string }{
		"not base64":     {"Phone", "ios", "%%%"},
		"not a key":      {"Phone", "ios", base64.StdEncoding.EncodeToString([]byte("nope"))},
		"RSA":            {"Phone", "ios", encodeDeviceKey(t, &rsaKey.PublicKey)},
		"P-384":          {"Phone", "ios", encodeDeviceKey(t, &p384.PublicKey)},
		"no label":       {"  ", "ios", good},
		"long label":     {strings.Repeat("x", 101), "ios", good},
		"other platform": {"Phone", "windows", good},
	}
	for name, tc := range cases {
		_, err := f.service.EnrollDeviceKey(f.user, nil, tc.label, tc.platform, tc.key)
		require.ErrorIs(t, err, ErrInvalidDeviceKey, name)
	}
}

func TestEnrollDeviceKeyNeedsTheGatewayOrigin(t *testing.T) {
	t.Parallel()
	database := dbtest.NewDatabase(t)
	service, err := NewService(database, "Test", nil, []byte("pepper"), "", "", "", "", nil)
	require.NoError(t, err)
	user, err := database.CreateUser("origin@example.com", "Origin", []string{"admin"})
	require.NoError(t, err)

	_, err = service.EnrollDeviceKey(user, nil, "Phone", "ios", encodeDeviceKey(t, &newP256Key(t).PublicKey))
	require.ErrorIs(t, err, ErrDeviceKeysUnavailable)
}

func TestEnrollDeviceKeyRefusesAKeyAlreadyEnrolled(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)

	_, err := f.service.EnrollDeviceKey(f.user, nil, "Again", "ios", encodeDeviceKey(t, &f.private.PublicKey))
	require.ErrorIs(t, err, db.ErrDeviceKeyExists)
}

func TestConfirmDeviceKeyNeedsThePhonesCode(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	enrollment, err := f.service.EnrollDeviceKey(
		f.user,
		nil,
		"Pixel",
		"android",
		encodeDeviceKey(t, &newP256Key(t).PublicKey),
	)
	require.NoError(t, err)
	require.Regexp(t, `^[A-Z2-9]{4}-[A-Z2-9]{4}$`, enrollment.ConfirmationCode)

	_, err = f.service.ConfirmDeviceKey(f.user, enrollment.Key.PublicID, "AAAA-AAAA")
	require.ErrorIs(t, err, db.ErrDeviceKeyCodeMismatch)

	// The code is accepted in any case, without its dash
	typed := strings.ToLower(strings.ReplaceAll(enrollment.ConfirmationCode, "-", " "))
	key, err := f.service.ConfirmDeviceKey(f.user, enrollment.Key.PublicID, typed)
	require.NoError(t, err)
	require.NotNil(t, key.ConfirmedAt)

	_, err = f.service.ConfirmDeviceKey(f.user, enrollment.Key.PublicID, enrollment.ConfirmationCode)
	require.ErrorIs(t, err, db.ErrDeviceKeyConfirmed)
}

func TestFiveWrongCodesDeleteTheUnconfirmedKey(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	enrollment, err := f.service.EnrollDeviceKey(
		f.user,
		nil,
		"Pixel",
		"android",
		encodeDeviceKey(t, &newP256Key(t).PublicKey),
	)
	require.NoError(t, err)

	for range 4 {
		_, err = f.service.ConfirmDeviceKey(f.user, enrollment.Key.PublicID, "WRONGCODE")
		require.ErrorIs(t, err, db.ErrDeviceKeyCodeMismatch)
	}
	_, err = f.service.ConfirmDeviceKey(f.user, enrollment.Key.PublicID, "WRONGCODE")
	require.ErrorIs(t, err, db.ErrDeviceKeyCodeMismatch)

	// The right code no longer helps: the key is gone
	_, err = f.service.ConfirmDeviceKey(f.user, enrollment.Key.PublicID, enrollment.ConfirmationCode)
	require.ErrorIs(t, err, db.ErrDeviceKeyNotFound)
}

func TestANewEnrolmentReplacesTheUnconfirmedKey(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	first, err := f.service.EnrollDeviceKey(f.user, nil, "One", "ios", encodeDeviceKey(t, &newP256Key(t).PublicKey))
	require.NoError(t, err)
	_, err = f.service.EnrollDeviceKey(f.user, nil, "Two", "ios", encodeDeviceKey(t, &newP256Key(t).PublicKey))
	require.NoError(t, err)

	_, err = f.service.ConfirmDeviceKey(f.user, first.Key.PublicID, first.ConfirmationCode)
	require.ErrorIs(t, err, db.ErrDeviceKeyNotFound)
	keys, err := f.database.ListDeviceKeys(f.user.ID)
	require.NoError(t, err)
	require.Len(t, keys, 2, "the confirmed key and the newest unconfirmed one")
}

func TestAnUnconfirmedKeyCantSign(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	enrollment, err := f.service.EnrollDeviceKey(
		f.user,
		nil,
		"Pixel",
		"android",
		encodeDeviceKey(t, &newP256Key(t).PublicKey),
	)
	require.NoError(t, err)
	request := f.request(t, "deploy")

	_, err = f.service.StartDeviceKeyChallenge(
		f.user,
		enrollment.Key.PublicID,
		DeviceKeyActionApproveDeploy,
		request.PublicID,
	)
	require.ErrorIs(t, err, db.ErrDeviceKeyNotFound)
}

func TestDeviceKeySignsAStatementOfTheRequest(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	request := f.request(t, "Ship the billing fix")

	challenge := f.challenge(t, request.PublicID)
	var statement struct {
		Statement
		Details DeployApprovalDetails `json:"details"`
	}
	require.NoError(t, json.Unmarshal(challenge.Statement, &statement))
	require.Equal(t, deviceKeyTestOrigin, statement.Gateway)
	require.Equal(t, DeviceKeyActionApproveDeploy, statement.Action)
	require.Equal(t, request.PublicID, statement.Target)
	require.Equal(t, f.user.Email, statement.Approver)
	require.Equal(t, f.key.PublicID, statement.DeviceKey)
	require.Equal(t, request.GitCommitHash, statement.Details.Commit)
	require.Equal(t, "Ship the billing fix", statement.Details.Message)
	require.Equal(t, "ci", statement.Details.CIToken)
	require.NotEmpty(t, statement.Nonce)

	verified, err := f.verify(
		t,
		challenge,
		f.sign(t, challenge.Statement),
		DeviceKeyActionApproveDeploy,
		request.PublicID,
	)
	require.NoError(t, err)
	require.Equal(t, challenge.Statement, verified.Statement)
	require.Equal(t, f.key.PublicID, verified.Key.PublicID)

	keys, err := f.database.ListDeviceKeys(f.user.ID)
	require.NoError(t, err)
	require.NotNil(t, keys[0].LastUsedAt)
}

func TestADeviceKeyChallengeIsSingleUse(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	request := f.request(t, "deploy")
	challenge := f.challenge(t, request.PublicID)
	signature := f.sign(t, challenge.Statement)

	_, err := f.verify(t, challenge, signature, DeviceKeyActionApproveDeploy, request.PublicID)
	require.NoError(t, err)
	_, err = f.verify(t, challenge, signature, DeviceKeyActionApproveDeploy, request.PublicID)
	require.ErrorIs(t, err, db.ErrDeviceKeyChallengeNotFound)
}

func TestADeviceKeySignatureOnlyAuthorizesItsActionAndTarget(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	approve := f.request(t, "deploy one")
	other := f.request(t, "deploy two")
	challenge := f.challenge(t, approve.PublicID)
	signature := f.sign(t, challenge.Statement)

	_, err := f.verify(t, challenge, signature, DeviceKeyActionApproveDeploy, other.PublicID)
	require.ErrorIs(t, err, db.ErrDeviceKeyChallengeNotFound, "another request")
	_, err = f.verify(t, challenge, signature, DeviceKeyActionRejectDeploy, approve.PublicID)
	require.ErrorIs(t, err, db.ErrDeviceKeyChallengeNotFound, "another action")

	_, err = f.verify(t, challenge, signature, DeviceKeyActionApproveDeploy, approve.PublicID)
	require.NoError(t, err)
}

func TestADeviceKeySignatureOfOtherBytesFails(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	request := f.request(t, "deploy")
	challenge := f.challenge(t, request.PublicID)

	_, err := f.verify(
		t,
		challenge,
		f.sign(t, []byte("something else")),
		DeviceKeyActionApproveDeploy,
		request.PublicID,
	)
	require.ErrorIs(t, err, ErrDeviceKeySignature)

	// Another key's signature of the right statement fails too
	other := newP256Key(t)
	digest := sha256.Sum256(challenge.Statement)
	otherSignature, err := ecdsa.SignASN1(rand.Reader, other, digest[:])
	require.NoError(t, err)
	challenge = f.challenge(t, request.PublicID)
	_, err = f.verify(t, challenge, otherSignature, DeviceKeyActionApproveDeploy, request.PublicID)
	require.ErrorIs(t, err, ErrDeviceKeySignature)
}

func TestADeviceKeyRefusesARequestThatChangedAfterThePhoneShowedIt(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	request := f.request(t, "deploy")
	challenge := f.challenge(t, request.PublicID)
	_, err := f.database.DB().
		Exec("UPDATE deploy_approval_requests SET message = 'something else' WHERE id = $1", request.ID)
	require.NoError(t, err)

	_, err = f.verify(t, challenge, f.sign(t, challenge.Statement), DeviceKeyActionApproveDeploy, request.PublicID)
	require.ErrorIs(t, err, ErrDeviceKeySignature)
}

func TestADeviceKeyCantSignOtherActions(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	request := f.request(t, "deploy")

	_, err := f.service.StartDeviceKeyChallenge(
		f.user,
		f.key.PublicID,
		"deploy_approval_request.extend",
		request.PublicID,
	)
	require.ErrorIs(t, err, ErrDeviceKeyAction)
	_, err = f.service.StartDeviceKeyChallenge(f.user, f.key.PublicID, "user.create", "someone@example.com")
	require.ErrorIs(t, err, ErrDeviceKeyAction)
}

func TestAnotherUsersDeviceKeyCantBeUsed(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	request := f.request(t, "deploy")
	other, err := f.database.CreateUser("other@example.com", "Other", []string{"admin"})
	require.NoError(t, err)

	_, err = f.service.StartDeviceKeyChallenge(other, f.key.PublicID, DeviceKeyActionApproveDeploy, request.PublicID)
	require.ErrorIs(t, err, db.ErrDeviceKeyNotFound)

	challenge := f.challenge(t, request.PublicID)
	_, err = f.service.VerifyDeviceKeySignature(
		other, challenge.ID, f.sign(t, challenge.Statement), DeviceKeyActionApproveDeploy, request.PublicID,
		"127.0.0.1", "test", nil,
	)
	require.ErrorIs(t, err, db.ErrDeviceKeyChallengeNotFound)
}

func TestARemovedDeviceKeysChallengeFails(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	request := f.request(t, "deploy")
	challenge := f.challenge(t, request.PublicID)
	_, err := f.database.DeleteDeviceKey(f.user.ID, f.key.PublicID)
	require.NoError(t, err)

	_, err = f.verify(t, challenge, f.sign(t, challenge.Statement), DeviceKeyActionApproveDeploy, request.PublicID)
	require.ErrorIs(t, err, db.ErrDeviceKeyChallengeNotFound)
}

func TestAnAdminMFAResetRemovesDeviceKeys(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)
	admin, err := f.database.CreateUser("reset-admin@example.com", "Admin", []string{"admin"})
	require.NoError(t, err)

	require.NoError(t, f.database.ResetUserMFA(f.user.ID, admin.ID))
	keys, err := f.database.ListDeviceKeys(f.user.ID)
	require.NoError(t, err)
	require.Empty(t, keys)
}

func TestDeviceKeysDontCountAsMFAEnrolment(t *testing.T) {
	t.Parallel()
	f := newDeviceKeyFixture(t)

	user, err := f.database.GetUserByID(f.user.ID)
	require.NoError(t, err)
	require.False(t, user.MFAEnrolled)
}
