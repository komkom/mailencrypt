package keystore

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	rootBucket          = []byte("users_keys")
	ErrNoKeysFound      = errors.New("no keys stored for email")
	ErrEmailNotFound    = errors.New("email bucket does not exist")
	ErrInvalidSignature = errors.New("key signature verification failed")
)

// Key holds a public key and the signature proving it was endorsed by a parent key.
type Key struct {
	Public    ed25519.PublicKey `json:"public"`
	Email     string            `json:"email"`
	Signature []byte            `json:"signature"`
}

func (k Key) signedPayload() []byte {
	buf := make([]byte, 0, len(k.Email)+1+len(k.Public))
	buf = append(buf, k.Email...)
	buf = append(buf, ':')
	buf = append(buf, k.Public...)
	return buf
}

func (k Key) Verify(prev ed25519.PublicKey) bool {
	if len(prev) != ed25519.PublicKeySize || len(k.Public) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(prev, k.signedPayload(), k.Signature)
}

// BoltKeyStore provides corruption-safe, persistent storage for per-email key chains.
type BoltKeyStore struct {
	db *bolt.DB
}

// Open opens (or creates) the bbolt database file and initializes the root bucket.
func Open(path string) (*BoltKeyStore, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("failed to open bbolt db: %w", err)
	}

	err = db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(rootBucket)
		return err
	})
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize root bucket: %w", err)
	}

	return &BoltKeyStore{db: db}, nil
}

// Close safely flushes and closes the underlying database.
func (s *BoltKeyStore) Close() error {
	return s.db.Close()
}

// getEmailBucket returns the existing bucket for email, or ErrEmailNotFound if none exists.
func getEmailBucket(tx *bolt.Tx, email string) (*bolt.Bucket, error) {
	if email == "" {
		return nil, fmt.Errorf("email cannot be empty")
	}

	root := tx.Bucket(rootBucket)
	if root == nil {
		return nil, fmt.Errorf("%w: %s", ErrEmailNotFound, email)
	}

	userBucket := root.Bucket([]byte(email))
	if userBucket == nil {
		return nil, fmt.Errorf("%w: %s", ErrEmailNotFound, email)
	}

	return userBucket, nil
}

// CreateEmailBucket creates a new bucket for email and stores initialKey as its first entry.
// No signature verification is performed on the initial root key.
func (s *BoltKeyStore) CreateEmailBucket(email string, initialKey Key) error {
	if email == "" {
		return fmt.Errorf("email cannot be empty")
	}
	if len(initialKey.Public) != ed25519.PublicKeySize {
		return fmt.Errorf("invalid public key size: got %d, want %d", len(initialKey.Public), ed25519.PublicKeySize)
	}

	// Ensure the stored key's Email field matches the bucket name
	initialKey.Email = email

	return s.db.Update(func(tx *bolt.Tx) error {
		root := tx.Bucket(rootBucket)

		// CreateBucket returns bolt.ErrBucketExists if the email is already registered
		userBucket, err := root.CreateBucket([]byte(email))
		if err != nil {
			return fmt.Errorf("failed to create bucket for %s: %w", email, err)
		}

		seq, err := userBucket.NextSequence()
		if err != nil {
			return fmt.Errorf("failed to generate sequence: %w", err)
		}

		seqKey := make([]byte, 8)
		binary.BigEndian.PutUint64(seqKey, seq)

		data, err := json.Marshal(initialKey)
		if err != nil {
			return fmt.Errorf("failed to marshal initial key: %w", err)
		}

		return userBucket.Put(seqKey, data)
	})
}

// AppendForEmail verifies that k is signed by the email's most recent key before appending it.
// Returns ErrEmailNotFound if the bucket does not exist, ErrNoKeysFound if the bucket is empty,
// or ErrInvalidSignature if verification against the last stored key fails.
func (s *BoltKeyStore) AppendForEmail(email string, k Key) error {
	return s.db.Update(func(tx *bolt.Tx) error {

		k.Email = email
		userBucket, err := getEmailBucket(tx, email)
		if err != nil {
			return err
		}

		// 1. Fetch the last inserted key; return an error if the bucket is empty
		seqBytes, valBytes := userBucket.Cursor().Last()
		if seqBytes == nil {
			return fmt.Errorf("%w: %s", ErrNoKeysFound, email)
		}

		// 2. Decode the last key and verify the new key's signature against it
		var lastKey Key
		if err := json.Unmarshal(valBytes, &lastKey); err != nil {
			return fmt.Errorf("failed to decode last key: %w", err)
		}

		if !k.Verify(lastKey.Public) {
			return fmt.Errorf("%w: not signed by latest key for %s", ErrInvalidSignature, email)
		}

		// 3. Verification succeeded: generate next sequence ID and append
		seq, err := userBucket.NextSequence()
		if err != nil {
			return fmt.Errorf("failed to generate sequence: %w", err)
		}

		seqKey := make([]byte, 8)
		binary.BigEndian.PutUint64(seqKey, seq)

		data, err := json.Marshal(k)
		if err != nil {
			return fmt.Errorf("failed to marshal key: %w", err)
		}

		return userBucket.Put(seqKey, data)
	})
}

// GetLastInsertedKeyForEmail returns the most recently inserted Key for the given email.
// Returns ErrEmailNotFound if the email bucket is missing, or ErrNoKeysFound if it is empty.
func (s *BoltKeyStore) GetLastInsertedKeyForEmail(email string) (Key, error) {
	var lastKey Key

	err := s.db.View(func(tx *bolt.Tx) error {
		userBucket, err := getEmailBucket(tx, email)
		if err != nil {
			return err
		}

		seqBytes, valBytes := userBucket.Cursor().Last()
		if seqBytes == nil {
			return fmt.Errorf("%w: %s", ErrNoKeysFound, email)
		}

		if err := json.Unmarshal(valBytes, &lastKey); err != nil {
			return fmt.Errorf("failed to decode key: %w", err)
		}

		return nil
	})

	return lastKey, err
}
