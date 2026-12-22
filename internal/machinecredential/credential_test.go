package machinecredential_test

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
)

func fileBackedConfig(t *testing.T) func() configuration.Configuration {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return func() configuration.Configuration {
		return configuration.NewWithOpts(configuration.WithFiles("snyk"))
	}
}

func newCredential(t *testing.T) machinecredential.Credential {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	return machinecredential.Credential{ClientID: "client-1", Key: key}
}

func TestLoad_NothingStoredIsNotEnrolled(t *testing.T) {
	_, err := machinecredential.Load(configuration.NewWithOpts())

	assert.ErrorIs(t, err, machinecredential.ErrNotEnrolled)
}

func TestLoad_RejectsUnusableValues(t *testing.T) {
	validKeyPEM, err := machineenrollment.EncodeKeyPEM(newCredential(t).Key)
	require.NoError(t, err)
	stored := func(clientID, keyPEM string) string {
		b, marshalErr := json.Marshal(map[string]string{"client_id": clientID, "private_key_pem": keyPEM})
		require.NoError(t, marshalErr)
		return string(b)
	}

	for name, value := range map[string]string{
		"malformed json": "{not json",
		"bad pem":        stored("client-1", "not a pem"),
		"missing key":    stored("client-1", ""),
		"missing client": stored("", string(validKeyPEM)),
	} {
		t.Run(name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)

			_, loadErr := machinecredential.Load(config)

			require.Error(t, loadErr)
			assert.NotErrorIs(t, loadErr, machinecredential.ErrNotEnrolled)
		})
	}
}

func TestSaveThenLoad_AcrossConfigurationInstances(t *testing.T) {
	open := fileBackedConfig(t)
	credential := newCredential(t)

	require.NoError(t, machinecredential.Save(t.Context(), open(), credential))
	loaded, err := machinecredential.Load(open())

	require.NoError(t, err)
	assert.Equal(t, credential.ClientID, loaded.ClientID)
	original, ok := credential.Key.(interface{ Equal(crypto.PrivateKey) bool })
	require.True(t, ok, "the key type can compare itself")
	assert.True(t, original.Equal(loaded.Key), "the multi-line PEM survives the file")
}

func TestClear_RemovesTheStoredCredential(t *testing.T) {
	open := fileBackedConfig(t)
	require.NoError(t, machinecredential.Save(t.Context(), open(), newCredential(t)))

	require.NoError(t, machinecredential.Clear(t.Context(), open()))

	_, err := machinecredential.Load(open())
	assert.ErrorIs(t, err, machinecredential.ErrNotEnrolled)
}

func TestClear_GivenTheSameConfiguration_WhenLoadedAfterClearing_ThenNothingIsStored(t *testing.T) {
	config := fileBackedConfig(t)()
	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))

	require.NoError(t, machinecredential.Clear(t.Context(), config))

	_, err := machinecredential.Load(config)
	assert.ErrorIs(t, err, machinecredential.ErrNotEnrolled)
}

func TestClear_KeepsOtherStoredValues(t *testing.T) {
	open := fileBackedConfig(t)
	config := open()
	config.PersistInStorage(configuration.API_URL)
	config.Set(configuration.API_URL, "https://api.example.test")
	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))

	require.NoError(t, machinecredential.Clear(t.Context(), config))

	assert.Equal(t, "https://api.example.test", open().GetString(configuration.API_URL))
	assert.Empty(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), "the in-memory view is cleared")
}

func TestClear_ReportsACorruptConfigFileAndKeepsTheInMemoryCredential(t *testing.T) {
	open := fileBackedConfig(t)
	config := open()
	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))
	require.NoError(t, os.WriteFile(configFilePath(t), []byte("{not json"), 0o600))

	err := machinecredential.Clear(t.Context(), config)

	require.Error(t, err)
	assert.NotEmpty(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
}

func TestClear_ReturnsTheStorageErrorFromTheMarker(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockStorage(ctrl)
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	writeErr := errors.New("disk full")
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil)
	storage.EXPECT().Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, gomock.Any()).DoAndReturn(func(_ string, value any) error {
		assert.True(t, configuration.IsKeyDeleted(value), "the deletion marker is written")
		return writeErr
	}).Times(1)
	storage.EXPECT().Unlock().Return(nil)

	err := machinecredential.Clear(t.Context(), config)

	require.ErrorIs(t, err, writeErr)
}

func TestClear_WithoutStorageClearsTheInMemoryView(t *testing.T) {
	config := configuration.NewWithOpts()
	config.SetStorage(nil)
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, `{"client_id":"c"}`)

	require.NoError(t, machinecredential.Clear(t.Context(), config))

	assert.Empty(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
}

func TestCheckStorage_AcceptsAMissingConfigFile(t *testing.T) {
	config := fileBackedConfig(t)()

	require.NoError(t, machinecredential.CheckStorage(t.Context(), config))
	assert.NoError(t, machinecredential.Clear(t.Context(), config))
}

func TestCheckStorage_ReportsACorruptConfigFile(t *testing.T) {
	open := fileBackedConfig(t)
	config := open()
	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))
	require.NoError(t, os.WriteFile(configFilePath(t), []byte("{not json"), 0o600))

	assert.Error(t, machinecredential.CheckStorage(t.Context(), config))
}

func TestCheckStorage_ReportsAnUnwritableStorage(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockStorage(ctrl)
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	writeErr := errors.New("read-only file system")
	gomock.InOrder(
		storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil),
		storage.EXPECT().Set(gomock.Any(), gomock.Any()).Return(writeErr),
		storage.EXPECT().Unlock().Return(nil),
	)

	err := machinecredential.CheckStorage(t.Context(), config)

	require.ErrorIs(t, err, writeErr)
}

func TestCheckStorage_ReportsALockHeldPastTheDeadlineWithoutWrappingIt(t *testing.T) {
	config := fileBackedConfig(t)()
	holder := configuration.NewJsonStorage(configFilePath(t))
	require.NoError(t, holder.Lock(t.Context(), time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.Unlock()) })
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	err := machinecredential.CheckStorage(ctx, config)

	assert.EqualError(t, err, "the configuration storage cannot be locked: context deadline exceeded")
	assert.NotErrorIs(t, err, context.DeadlineExceeded, "a host maps a wrapped context.DeadlineExceeded to its own exit code")
}

func TestCheckStorage_ReportsACanceledLock(t *testing.T) {
	storage := mocks.NewMockStorage(gomock.NewController(t))
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(context.Canceled)

	err := machinecredential.CheckStorage(t.Context(), config)

	assert.EqualError(t, err, "the configuration storage cannot be locked: context canceled")
	assert.ErrorIs(t, err, context.Canceled)
}

func TestCheckStorage_RefusesAConfigurationWithoutStorage(t *testing.T) {
	config := configuration.NewWithOpts()
	config.SetStorage(nil)

	assert.ErrorIs(t, machinecredential.CheckStorage(t.Context(), config), configuration.ErrNoStorage)
}

func TestCheckStorage_LoadsTheStoredCredentialAndLeavesTheFileUnchanged(t *testing.T) {
	open := fileBackedConfig(t)
	config := open()
	config.PersistInStorage(configuration.API_URL)
	config.Set(configuration.API_URL, "https://api.example.test")
	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))
	before, err := os.ReadFile(configFilePath(t))
	require.NoError(t, err)
	checked := open()
	checked.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, "")

	require.NoError(t, machinecredential.CheckStorage(t.Context(), checked))

	assert.Equal(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), checked.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	after, err := os.ReadFile(configFilePath(t))
	require.NoError(t, err)
	assert.Equal(t, string(before), string(after))
}

func TestCheckStorage_DoesNotPersistACredentialOnlyHeldInMemory(t *testing.T) {
	open := fileBackedConfig(t)
	config := open()
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, `{"client_id":"c"}`)

	require.NoError(t, machinecredential.CheckStorage(t.Context(), config))

	_, err := machinecredential.Load(open())
	assert.ErrorIs(t, err, machinecredential.ErrNotEnrolled)
}

func TestSave_WritesOneValueUnderTheStorageLock(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockStorage(ctrl)
	config := configuration.NewWithOpts()
	config.SetStorage(storage)

	var written any
	gomock.InOrder(
		storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil),
		storage.EXPECT().Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, gomock.Any()).DoAndReturn(func(_ string, value any) error {
			written = value
			return nil
		}).Times(1),
		storage.EXPECT().Unlock().Return(nil),
	)

	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))

	assert.Contains(t, written, `"client_id":"client-1"`)
	assert.Contains(t, written, `"private_key_pem"`)
}

func TestSave_FailsWithoutWritingWhenTheLockCannotBeTaken(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockStorage(ctrl)
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(context.DeadlineExceeded)

	err := machinecredential.Save(t.Context(), config, newCredential(t))

	require.ErrorIs(t, err, context.DeadlineExceeded)
	_, loadErr := machinecredential.Load(config)
	assert.ErrorIs(t, loadErr, machinecredential.ErrNotEnrolled, "nothing is kept in memory either")
}

func TestSigner_AssertionVerifiesAgainstTheKey(t *testing.T) {
	credential := newCredential(t)
	signer := machinecredential.NewKeySigner(credential.Key)

	assertionType, assertion, err := signer.ClientAssertion(t.Context(), "client-1", "https://api.example.test/oauth2/token")

	require.NoError(t, err)
	assert.Equal(t, machineenrollment.ClientAssertionType, assertionType)
	require.NoError(t, fakeapi.VerifyJWT(assertion, credential.Key.Public()))
	_, claims := fakeapi.DecodeJWT(t, assertion)
	assert.Equal(t, "client-1", claims["iss"])
	assert.Equal(t, "client-1", claims["sub"])
	assert.Equal(t, "https://api.example.test/oauth2/token", claims["aud"])
}

func configFilePath(t *testing.T) string {
	t.Helper()
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	return filepath.Join(home, ".config", "configstore", "snyk.json")
}

func TestSave_ReportsACorruptConfigFile(t *testing.T) {
	open := fileBackedConfig(t)
	path := configFilePath(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))
	config := open()

	err := machinecredential.Save(t.Context(), config, newCredential(t))

	require.Error(t, err)
	assert.Empty(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), "the in-memory view does not claim an unsaved value")
}

func TestSave_ReportsAnUnwritableConfigDirectory(t *testing.T) {
	open := fileBackedConfig(t)
	dir := filepath.Dir(configFilePath(t))
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.WriteFile(configFilePath(t)+".lock", nil, 0o600))
	require.NoError(t, os.Chmod(dir, 0o555))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(dir, 0o755)) })
	if f, createErr := os.Create(filepath.Join(dir, "probe")); createErr == nil {
		_ = f.Close()
		t.Skip("directory permissions are not enforced here (running as a privileged user)")
	}

	err := machinecredential.Save(t.Context(), open(), newCredential(t))

	assert.Error(t, err)
}

func TestSave_NeedsStorage(t *testing.T) {
	config := configuration.NewWithOpts()
	config.SetStorage(nil)

	err := machinecredential.Save(t.Context(), config, newCredential(t))

	require.Error(t, err)
	assert.Empty(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
}

func TestSave_ReturnsTheStorageErrorAndKeepsNothingInMemory(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockStorage(ctrl)
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	writeErr := errors.New("disk full")
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil)
	storage.EXPECT().Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, gomock.Any()).Return(writeErr).Times(1)
	storage.EXPECT().Unlock().Return(nil)

	err := machinecredential.Save(t.Context(), config, newCredential(t))

	require.ErrorIs(t, err, writeErr)
	assert.Empty(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
}

var (
	_ auth.ClientAssertionProvider = (*machinecredential.KeySigner)(nil)
	_ machinecredential.Signer     = auth.ClientAssertionProvider(nil)
)

func TestSecretTerms_SkipShortPEMLines(t *testing.T) {
	config := configuration.NewWithOpts()
	stored, err := json.Marshal(map[string]string{
		"client_id":       "client-1",
		"private_key_pem": "-----BEGIN PRIVATE KEY-----\nAAAAAAAAAAAAAAAAAAAAAAAA\nQQ==\n-----END PRIVATE KEY-----\n",
	})
	require.NoError(t, err)
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, string(stored))

	terms := machinecredential.SecretTerms(config)

	assert.Contains(t, terms, "AAAAAAAAAAAAAAAAAAAAAAAA")
	assert.NotContains(t, terms, "client-1", "a client id is not a secret")
	assert.NotContains(t, terms, "QQ==", "a short line would redact unrelated text")
}

func TestSave_WritesTheStorageOncePerSave(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockStorage(ctrl)
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).Times(2)
	storage.EXPECT().Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, gomock.Any()).Return(nil).Times(2)
	storage.EXPECT().Unlock().Return(nil).Times(2)

	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))
	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))

	_, err := machinecredential.Load(config)
	assert.NoError(t, err, "the in-memory view has the credential")
}

func TestPublish_MakesTheCredentialLoadableWithoutTouchingStorage(t *testing.T) {
	storage := mocks.NewMockStorage(gomock.NewController(t))
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	credential := newCredential(t)

	require.NoError(t, machinecredential.Publish(config, credential))

	loaded, err := machinecredential.Load(config)
	require.NoError(t, err)
	assert.Equal(t, credential.ClientID, loaded.ClientID)
}

func TestSecretTerms_IgnoresAPEMTooShortToBeAKey(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, `{"client_id":"c","private_key_pem":"a"}`)

	terms := machinecredential.SecretTerms(config)

	assert.NotContains(t, terms, "a", "it would redact every a in the logs")
	assert.Empty(t, terms)
}

func TestSave_OfADerivedConfigurationWritesOnlyThePinnedFile(t *testing.T) {
	isolateConfigHome(t)
	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.json")
	pinnedPath := filepath.Join(dir, "pinned.json")
	base := configuration.NewWithOpts(configuration.WithPinnedFile(basePath))
	credential := newCredential(t)

	derived, err := configuration.Derive(base, configuration.WithPinnedFile(pinnedPath))
	require.NoError(t, err)
	require.NoError(t, machinecredential.Save(t.Context(), derived, credential))

	assert.FileExists(t, pinnedPath)
	assert.NoFileExists(t, basePath)
	assert.Empty(t, base.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
}

func TestSave_InvalidPinnedFileHasNoStorageAndWritesNothing(t *testing.T) {
	isolateConfigHome(t)
	dir := t.TempDir()
	config := configuration.NewWithOpts(configuration.WithPinnedFile(dir))
	require.Nil(t, config.GetStorage())

	err := machinecredential.Save(t.Context(), config, newCredential(t))

	require.Error(t, err)
	assert.ErrorContains(t, err, "no storage")
	entries, readErr := os.ReadDir(dir)
	require.NoError(t, readErr)
	assert.Empty(t, entries)
}

func isolateConfigHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
}

func TestSaveAndClear_ReportAFailedWriteWithTheirOwnMessage(t *testing.T) {
	storage := mocks.NewMockStorage(gomock.NewController(t))
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).Times(2)
	storage.EXPECT().Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, gomock.Any()).Return(errors.New("disk full")).Times(2)
	storage.EXPECT().Unlock().Return(nil).Times(2)

	assert.EqualError(t, machinecredential.Save(t.Context(), config, newCredential(t)), "failed storing machine credential: disk full")
	assert.EqualError(t, machinecredential.Clear(t.Context(), config), "failed removing the machine credential: disk full")
}

func TestCheckStorage_ReadsTheCredentialWhileHoldingTheLock(t *testing.T) {
	storage := mocks.NewMockStorage(gomock.NewController(t))
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	gomock.InOrder(
		storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil),
		storage.EXPECT().Set(gomock.Any(), gomock.Any()).Return(nil),
		storage.EXPECT().Refresh(config, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE).Return(nil),
		storage.EXPECT().Unlock().Return(nil),
	)

	require.NoError(t, machinecredential.CheckStorage(t.Context(), config))
}

func TestSave_ThroughACloneIsReadBackFromTheFile(t *testing.T) {
	open := fileBackedConfig(t)
	credential := newCredential(t)

	require.NoError(t, machinecredential.Save(t.Context(), open().Clone(), credential))

	loaded, err := machinecredential.Load(open())
	require.NoError(t, err)
	assert.Equal(t, credential.ClientID, loaded.ClientID)
}

func TestSaveThenLoad_RoundTripsOrigin(t *testing.T) {
	open := fileBackedConfig(t)
	credential := newCredential(t)
	credential.Origin = "HTTPS://APP.EU.SNYK.IO:0443/api/v1?"

	require.NoError(t, machinecredential.Save(t.Context(), open(), credential))

	loaded, err := machinecredential.Load(open())
	require.NoError(t, err)
	assert.Equal(t, "https://api.eu.snyk.io", loaded.Origin)

	identity, err := machinecredential.LoadIdentity(open())
	require.NoError(t, err)
	assert.Equal(t, "https://api.eu.snyk.io", identity.Origin)
}

func TestSaveAndLoad_RejectsInvalidOrigin(t *testing.T) {
	t.Run("save_rejects_invalid_origin", func(t *testing.T) {
		open := fileBackedConfig(t)
		credential := newCredential(t)
		credential.Origin = "   "

		err := machinecredential.Save(t.Context(), open(), credential)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "origin")
	})

	t.Run("load_rejects_invalid_stored_origin", func(t *testing.T) {
		open := fileBackedConfig(t)
		config := open()
		require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))

		raw := config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
		var doc map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &doc))

		for _, badOrigin := range []string{"   ", "not-a-url", "https://user:pass@api.snyk.io", "https://api.snyk.io:0"} {
			doc["origin"] = badOrigin
			encoded, err := json.Marshal(doc)
			require.NoError(t, err)
			config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, string(encoded))

			_, err = machinecredential.Load(config)
			require.Error(t, err, badOrigin)
			assert.Contains(t, err.Error(), "invalid origin")
		}
	})

	t.Run("load_normalizes_non_canonical_stored_origin", func(t *testing.T) {
		open := fileBackedConfig(t)
		config := open()
		require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))

		raw := config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
		var doc map[string]any
		require.NoError(t, json.Unmarshal([]byte(raw), &doc))
		doc["origin"] = "HTTPS://APP.EU.SNYK.IO/v1?"
		encoded, err := json.Marshal(doc)
		require.NoError(t, err)
		config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, string(encoded))

		loaded, err := machinecredential.Load(config)
		require.NoError(t, err)
		assert.Equal(t, "https://api.eu.snyk.io", loaded.Origin)
	})
}

func TestSave_OmitsOriginWhenEmpty(t *testing.T) {
	open := fileBackedConfig(t)
	config := open()

	require.NoError(t, machinecredential.Save(t.Context(), config, newCredential(t)))

	raw := config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	assert.NotContains(t, raw, `"origin"`)
	identity, err := machinecredential.LoadIdentity(open())
	require.NoError(t, err)
	assert.Empty(t, identity.Origin)
}

func TestCanonicalOrigin(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{raw: "HTTPS://APP.EU.SNYK.IO/api/v1?x=1", want: "https://api.eu.snyk.io"},
		{raw: "  https://api.snyk.io?  ", want: "https://api.snyk.io"},
		{raw: "https://app.eu.snyk.io/api/v1?", want: "https://api.eu.snyk.io"},
		{raw: "https://api.snyk.io/v1#section", want: "https://api.snyk.io"},
		{raw: "https://api.snyk.io:443/v1", want: "https://api.snyk.io"},
		{raw: "https://api.snyk.io:0443/v1", want: "https://api.snyk.io"},
		{raw: "https://api.snyk.io:80/", want: "https://api.snyk.io:80"},
		{raw: "http://api.snyk.io:443/", want: "http://api.snyk.io:443"},
		{raw: "https://api.snyk.io:", want: "https://api.snyk.io"},
		{raw: "http://127.0.0.1:80/", want: "http://127.0.0.1"},
		{raw: "http://127.0.0.1:0080/", want: "http://127.0.0.1"},
		{raw: "http://127.0.0.1:08080/", want: "http://127.0.0.1:8080"},
		{raw: "http://127.0.0.1:54321/", want: "http://127.0.0.1:54321"},
		{raw: "http://[::1]:8080/", want: "http://[::1]:8080"},
		{raw: "http://[::1]:80/", want: "http://[::1]"},
	} {
		got, err := machinecredential.CanonicalOrigin(tc.raw)
		require.NoError(t, err, tc.raw)
		assert.Equal(t, tc.want, got, tc.raw)
	}

	for _, bad := range []string{
		"",
		"   ",
		"not-a-url",
		"ftp://api.snyk.io",
		"https://user:pass@api.snyk.io",
		"https://:443",
		"https://:",
		"https://api.snyk.io:0",
		"https://api.snyk.io:65536",
		"https://api.snyk.io:99999",
	} {
		got, err := machinecredential.CanonicalOrigin(bad)
		require.Error(t, err, bad)
		assert.Empty(t, got, bad)
		assert.Contains(t, err.Error(), "valid http(s) URL", bad)
	}
}

func TestIsOriginHost(t *testing.T) {
	subdomains := []string{"deeproxy"}
	for raw, want := range map[string]bool{
		"https://api.snyk.io/rest/whoami":           true,
		"HTTPS://API.SNYK.IO:443/v1/user":           true,
		"https://deeproxy.snyk.io/filters":          true,
		"https://api.snyk.io.evil.tld/rest":         false,
		"https://deeproxy.snyk.io.evil.tld/filters": false,
		"https://api.snyk.io:8443/rest":             false,
		"http://api.snyk.io/rest":                   false,
		"https://app.snyk.io/rest":                  false,
		"https://evil.tld/https://api.snyk.io":      false,
		"https://user@api.snyk.io/rest":             false,
	} {
		u, err := url.Parse(raw)
		require.NoError(t, err, raw)
		assert.Equal(t, want, machinecredential.IsOriginHost("https://api.snyk.io", u, subdomains), raw)
	}
	assert.False(t, machinecredential.IsOriginHost("https://api.snyk.io", nil, subdomains))
}

func TestIsOriginHost_IgnoresSubdomainsThatAreNotOneLabel(t *testing.T) {
	for subdomain, target := range map[string]string{
		"api.eu": "https://api.eu.snyk.io/rest",
		"$":      "https://$.snyk.io/rest",
	} {
		u, err := url.Parse(target)
		require.NoError(t, err, target)
		assert.False(t, machinecredential.IsOriginHost("https://api.snyk.io", u, []string{subdomain}), subdomain)
	}
}
