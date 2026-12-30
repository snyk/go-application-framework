package configuration_test

import (
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
)

func isolateHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
}

// expectBind expects one Bind on storage and returns what it was called with once it has been.
func expectBind(storage *mocks.MockBoundStorage, result configuration.Storage) (*configuration.Configuration, *configuration.Storage) {
	var boundTo configuration.Configuration
	var inner configuration.Storage
	storage.EXPECT().Bind(gomock.Any(), gomock.Any()).DoAndReturn(func(c configuration.Configuration, i configuration.Storage) configuration.Storage {
		boundTo, inner = c, i
		return result
	})
	return &boundTo, &inner
}

func Test_BoundStorage_GivenSetStorage_ThenItIsBoundToTheConfiguration(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockBoundStorage(ctrl)
	bound := mocks.NewMockBoundStorage(ctrl)
	boundTo, inner := expectBind(storage, bound)
	config := configuration.NewInMemory()

	config.SetStorage(storage)

	assert.Same(t, config, *boundTo)
	assert.Nil(t, *inner)
	assert.Same(t, bound, config.GetStorage())
}

func Test_BoundStorage_GivenClone_ThenItIsBoundToTheClone(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockBoundStorage(ctrl)
	bound := mocks.NewMockBoundStorage(ctrl)
	expectBind(storage, bound)
	config := configuration.NewInMemory()
	config.SetStorage(storage)
	boundToClone := mocks.NewMockBoundStorage(ctrl)
	boundTo, inner := expectBind(bound, boundToClone)

	clone := config.Clone()

	assert.Same(t, clone, *boundTo)
	assert.Nil(t, *inner)
	assert.Same(t, boundToClone, clone.GetStorage())
	assert.Same(t, bound, config.GetStorage())
}

func Test_BoundStorage_GivenDerive_ThenItIsBoundToTheDerivedConfigurationAroundItsOwnFile(t *testing.T) {
	isolateHome(t)
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockBoundStorage(ctrl)
	bound := mocks.NewMockBoundStorage(ctrl)
	expectBind(storage, bound)
	base := configuration.NewWithOpts(configuration.WithPinnedFile(filepath.Join(t.TempDir(), "base.json")))
	base.SetStorage(storage)
	boundToDerived := mocks.NewMockBoundStorage(ctrl)
	boundTo, inner := expectBind(bound, boundToDerived)
	file := filepath.Join(t.TempDir(), "profile.json")

	derived, err := configuration.Derive(base, configuration.WithPinnedFile(file))
	require.NoError(t, err)

	assert.Same(t, derived, *boundTo)
	require.IsType(t, &configuration.JsonStorage{}, *inner)
	boundToDerived.EXPECT().Inner().Return(*inner)
	assert.Equal(t, file, configuration.StorageLocation(derived))
	assert.Same(t, boundToDerived, derived.GetStorage())
}

func Test_BoundStorage_GivenDeriveWithoutFileStorage_ThenItStaysInMemory(t *testing.T) {
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockBoundStorage(ctrl)
	expectBind(storage, mocks.NewMockBoundStorage(ctrl))
	base := configuration.NewInMemory()
	base.SetStorage(storage)

	derived, err := configuration.Derive(base)
	require.NoError(t, err)

	assert.Nil(t, derived.GetStorage())
}

func Test_BoundStorage_GivenStorageLocation_ThenItIsTheFileOfTheInnerStorage(t *testing.T) {
	isolateHome(t)
	file := filepath.Join(t.TempDir(), "profile.json")
	inner := configuration.NewWithOpts(configuration.WithPinnedFile(file)).GetStorage()
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockBoundStorage(ctrl)
	bound := mocks.NewMockBoundStorage(ctrl)
	bound.EXPECT().Inner().Return(inner)
	expectBind(storage, bound)
	config := configuration.NewInMemory()
	config.SetStorage(storage)

	assert.Equal(t, file, configuration.StorageLocation(config))
}

func Test_BoundStorage_GivenConcurrentCloneDeriveAndSetStorage_ThenEachConfigurationGetsItsOwnCopy(t *testing.T) {
	isolateHome(t)
	ctrl := gomock.NewController(t)
	var newCopy func() *mocks.MockBoundStorage
	newCopy = func() *mocks.MockBoundStorage {
		storage := mocks.NewMockBoundStorage(ctrl)
		storage.EXPECT().Bind(gomock.Any(), gomock.Any()).DoAndReturn(func(configuration.Configuration, configuration.Storage) configuration.Storage {
			return newCopy()
		}).AnyTimes()
		return storage
	}
	storage := newCopy()
	base := configuration.NewWithOpts(configuration.WithPinnedFile(filepath.Join(t.TempDir(), "base.json")))
	base.SetStorage(storage)
	dir := t.TempDir()

	var mu sync.Mutex
	var copies []configuration.Storage
	keep := func(s configuration.Storage) {
		mu.Lock()
		defer mu.Unlock()
		copies = append(copies, s)
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(3)
		go func() {
			defer wg.Done()
			keep(base.Clone().GetStorage())
		}()
		go func() {
			defer wg.Done()
			derived, err := configuration.Derive(base, configuration.WithPinnedFile(filepath.Join(dir, fmt.Sprintf("%d.json", i))))
			assert.NoError(t, err)
			keep(derived.GetStorage())
		}()
		go func() {
			defer wg.Done()
			base.SetStorage(storage)
		}()
	}
	wg.Wait()

	distinct := map[configuration.Storage]bool{storage: true}
	for _, c := range copies {
		require.NotNil(t, c)
		assert.False(t, distinct[c], "a configuration shares the copy of another")
		distinct[c] = true
	}
}

func Test_BoundStorage_GivenNoFileStorageBecauseOfNoHomeDirectory_WhenCheckStorage_ThenTheReasonIsReported(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Chdir(t.TempDir())
	ctrl := gomock.NewController(t)
	storage := mocks.NewMockBoundStorage(ctrl)
	bound := mocks.NewMockBoundStorage(ctrl)
	bound.EXPECT().Inner().Return(nil)
	expectBind(storage, bound)
	config := configuration.NewWithOpts(configuration.WithFiles("snyk"))
	config.SetStorage(storage)

	assert.ErrorIs(t, configuration.CheckStorage(t.Context(), config), configuration.ErrNoHomeDirectory)
}
