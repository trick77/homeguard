// Package sealbox encrypts single values for the database: a copy of it must not hand out the credentials in it.
package sealbox

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

const keySize = 32

var (
	// ErrKey is a key of the wrong length.
	ErrKey = errors.New("the key has to be 32 bytes")
	// ErrOpen is a value that was sealed with another key, or is damaged.
	ErrOpen = errors.New("the value cannot be decrypted")
)

// Box seals and opens with one key, AES-256-GCM. Safe for concurrent use.
type Box struct{ aead cipher.AEAD }

// New returns a Box for a key of 32 bytes.
func New(key []byte) (Box, error) {
	if len(key) != keySize { // AES would take a shorter one, as AES-128
		return Box{}, ErrKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return Box{}, ErrKey
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return Box{}, err
	}
	return Box{aead}, nil
}

// Seal returns nonce||ciphertext.
func (b Box) Seal(s string) []byte {
	return b.aead.Seal(nil, nil, []byte(s), nil) //nolint:gosec // no fixed nonce: this AEAD draws a random one itself
}

// Open returns what Seal was given, or ErrOpen.
func (b Box) Open(enc []byte) (string, error) {
	plain, err := b.aead.Open(nil, nil, enc, nil)
	if err != nil {
		return "", ErrOpen
	}
	return string(plain), nil
}
