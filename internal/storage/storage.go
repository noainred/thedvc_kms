// Package storage is the key node's on-disk store: a single transactional
// file. Nothing in it is trusted to be secret on its own; the kms package
// encrypts what must stay secret before it gets here.
package storage

import (
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Buckets of the store.
const (
	BucketSys      = "sys"              // seal configuration and the encrypted keyring
	BucketVault    = "vault"            // encrypted device account secrets
	BucketAccounts = "accounts"         // user accounts, by email
	BucketRequests = "account-requests" // account applications
	BucketChanges  = "account-changes"  // requests to change an account: its IP, its roles, its approval right, its MFA
	BucketAcctAux  = "account-aux"      // counters, activation codes, login tickets, sessions, mail delivery states
	BucketMail     = "mail"             // the key node's encrypted login at the mail server
)

var buckets = []string{BucketSys, BucketVault, BucketAccounts, BucketRequests, BucketChanges, BucketAcctAux, BucketMail}

// Store is an open store file.
type Store struct {
	db *bolt.DB
}

// Open opens the store at path, creating it if it does not exist.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("storage: opening %s: %w", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range buckets {
			if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, fmt.Errorf("storage: preparing %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close closes the store file.
func (s *Store) Close() error { return s.db.Close() }

// View runs fn in a read-only transaction.
func (s *Store) View(fn func(*Tx) error) error {
	return s.db.View(func(tx *bolt.Tx) error { return fn(&Tx{tx}) })
}

// Update runs fn in a read-write transaction. The changes are kept only if
// fn returns nil; any error undoes all of them.
func (s *Store) Update(fn func(*Tx) error) error {
	return s.db.Update(func(tx *bolt.Tx) error { return fn(&Tx{tx}) })
}

// Tx is a transaction on the store.
type Tx struct {
	tx *bolt.Tx
}

var errNoBucket = errors.New("storage: unknown bucket")

// Get returns a copy of the value at key, or nil if there is none.
func (t *Tx) Get(bucket, key string) []byte {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return nil
	}
	v := b.Get([]byte(key))
	if v == nil {
		return nil
	}
	return append([]byte{}, v...)
}

// Put stores value at key.
func (t *Tx) Put(bucket, key string, value []byte) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return errNoBucket
	}
	return b.Put([]byte(key), value)
}

// Delete removes key. Removing a key that is not there is not an error.
func (t *Tx) Delete(bucket, key string) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return errNoBucket
	}
	return b.Delete([]byte(key))
}

// ForEach calls fn for every key of the bucket, in key order, with a copy
// of its value.
func (t *Tx) ForEach(bucket string, fn func(key string, value []byte) error) error {
	b := t.tx.Bucket([]byte(bucket))
	if b == nil {
		return errNoBucket
	}
	return b.ForEach(func(k, v []byte) error {
		return fn(string(k), append([]byte{}, v...))
	})
}
