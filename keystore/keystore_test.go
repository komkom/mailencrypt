package keystore

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestStore opens an isolated BoltKeyStore in a temporary directory and closes it automatically.
func newTestStore(t *testing.T) *BoltKeyStore {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test_keys.db")

	store, err := Open(dbPath)
	require.NoError(t, err)

	t.Cleanup(func() {
		assert.NoError(t, store.Close())
	})

	return store
}

// newRotatedKey generates a new key pair and signs (email + public) using issuerPriv.
func newRotatedKey(t *testing.T, email string, issuerPriv ed25519.PrivateKey) (Key, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	k := Key{
		Public: pub,
		Email:  email,
	}
	k.Signature = ed25519.Sign(issuerPriv, k.signedPayload())
	return k, priv
}

func TestMissingBucketAndValidationErrors(t *testing.T) {
	store := newTestStore(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	const email = "nonexistent@example.com"
	k, _ := newRotatedKey(t, email, priv)

	// 1. Appending to a missing email bucket returns ErrEmailNotFound
	err = store.AppendForEmail(email, k)
	require.ErrorIs(t, err, ErrEmailNotFound)

	// 2. Reading from a missing email bucket returns ErrEmailNotFound
	_, err = store.GetLastInsertedKeyForEmail(email)
	require.ErrorIs(t, err, ErrEmailNotFound)

	// 3. Creating a bucket with an empty email or invalid key size fails
	require.Error(t, store.CreateEmailBucket("", Key{Public: pub}))
	require.Error(t, store.CreateEmailBucket("badkey@example.com", Key{Public: []byte("too-short")}))
}

func TestKeyRotationAndReplayProtection(t *testing.T) {
	store := newTestStore(t)
	const aliceEmail = "alice@example.com"
	const bobEmail = "bob@example.com"

	// 1. Register Alice with an initial root key (no signature required)
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, store.CreateEmailBucket(aliceEmail, Key{Public: rootPub}))

	// 2. Creating the same email bucket twice must return an error
	require.Error(t, store.CreateEmailBucket(aliceEmail, Key{Public: rootPub}))

	// 3. Rotate Alice's key to Key 2 (signed by rootPriv)
	key2, priv2 := newRotatedKey(t, aliceEmail, rootPriv)
	require.NoError(t, store.AppendForEmail(aliceEmail, key2))

	// 4. Attempting to rotate again with the old rootPriv must fail with ErrInvalidSignature
	staleKey, _ := newRotatedKey(t, aliceEmail, rootPriv)
	err = store.AppendForEmail(aliceEmail, staleKey)
	require.ErrorIs(t, err, ErrInvalidSignature)

	// 5. Register Bob with the same rootPub and verify Alice's signature cannot be replayed on Bob
	require.NoError(t, store.CreateEmailBucket(bobEmail, Key{Public: rootPub}))
	err = store.AppendForEmail(bobEmail, key2)
	require.ErrorIs(t, err, ErrInvalidSignature)

	// 6. Rotate Alice's key to Key 3 (signed by priv2) and confirm it is returned as latest
	key3, _ := newRotatedKey(t, aliceEmail, priv2)
	require.NoError(t, store.AppendForEmail(aliceEmail, key3))

	latest, err := store.GetLastInsertedKeyForEmail(aliceEmail)
	require.NoError(t, err)
	assert.Equal(t, key3.Public, latest.Public)
	assert.Equal(t, aliceEmail, latest.Email)
}

func TestInsertionOrderAndPersistence(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "persist_keys.db")
	const email = "order@example.com"

	store, err := Open(dbPath)
	require.NoError(t, err)

	rootPub, currentPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, store.CreateEmailBucket(email, Key{Public: rootPub}))

	// Perform 15 rapid sequential key rotations
	var expectedLast Key
	for i := 0; i < 15; i++ {
		nextKey, nextPriv := newRotatedKey(t, email, currentPriv)
		require.NoError(t, store.AppendForEmail(email, nextKey))
		expectedLast = nextKey
		currentPriv = nextPriv
	}

	// Close and reopen the database file to verify durability on disk
	require.NoError(t, store.Close())

	reopened, err := Open(dbPath)
	require.NoError(t, err)
	defer func() {
		assert.NoError(t, reopened.Close())
	}()

	got, err := reopened.GetLastInsertedKeyForEmail(email)
	require.NoError(t, err)
	assert.Equal(t, expectedLast.Public, got.Public)
	assert.Equal(t, expectedLast.Signature, got.Signature)
}
